"""First-stage precomputed query sets over accepted shards, links and pinned reference feeds.

Each product reads only accepted, hash-pinned inputs and publishes bounded ``precomputed_fact``
records with a coverage row named for its query set. A missing producer or input yields a scoped
``unavailable`` row and no facts; an incomplete input yields ``partial`` with named gaps. An empty
result is never published as a clean one. No product executes target code or a scanner.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import sqlite3
import string
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote

from appsec_review.indexing.behavior import project_behaviors
from appsec_review.indexing.derive import Derived, bounded_gaps, fact
from appsec_review.indexing.links import (
    ARTIFACT_KINDS, CATALOG, REDACTED, advisory_identity, advisory_pairs, catalog_sources, package_identity,
    LinkContext,
)
from appsec_review.indexing.store import ShardSet, digest
from appsec_review.retrieval.boundary_members import BOUNDARY_SCHEMA, member_pages
from appsec_review.retrieval.model import (
    EntityKind, EntityRecord, LogicalIdentity, RelationKind, RelationRecord, normalize_relative_path,
)
from appsec_review.retrieval.precomputed import QUERY_SETS, RETIRED_GRAPH_SETS
from appsec_review.storage import file_sha256

if TYPE_CHECKING:
    from appsec_review.threat_model.contract import SourceSpan


FIRST_STAGE_SETS = (
    "build_provenance", "artifact_inventory", "dependency_advisories", "scanner_correlation", "ci_trust",
    "history_context", "control_evidence", "reference_intelligence", "symbol_links", "document_context",
    "threat_boundaries",
)
_CWE = re.compile(r"(?i)\bcwe[-_/ ]?0*(\d{1,5})\b")
# A pinned reference feed older than its freshness bound makes the whole product's coverage stale.
_STALE_GAP = re.compile(r"^(?:[a-z]+_)?stale_feed:")


from appsec_review.retrieval.observations import classify as classify_observation
from appsec_review.review.dispositions import FIRST_PARTY, SourceDispositions


@dataclass(frozen=True, slots=True)
class ProductContext:
    run_root: Path
    snapshot: str
    shards: ShardSet                       # accepted shards plus this attempt's link shards
    links: Mapping[str, Mapping[str, Any]]  # link family -> shard identity
    feeds: Mapping[str, Mapping[str, Any]]
    owasp: Mapping[str, Any]
    max_facts: int
    rule_version: str = ""
    # "index" decides inventory OSV matches against affected versions and ranges (osv_matching).
    osv_version_matching: str = "disabled"
    threat_model: Mapping[str, Any] = field(default_factory=dict)
    source_dispositions: SourceDispositions = field(default_factory=SourceDispositions)
    unit_statuses: Mapping[str, Mapping[str, str]] = field(default_factory=dict)
    # Owning component ids of a file, primary first (indexing.component_owners); None when they are not usable.
    component_owners: Callable[[str], tuple[tuple[str, ...], str]] | None = None
    component_owner_problem: str = ""

    @property
    def link_context(self) -> LinkContext:
        return LinkContext(self.snapshot, self.shards, self.max_facts)


@dataclass(frozen=True, slots=True)
class ProductRule:
    query_set: str
    version: str
    select: Callable[[ShardSet], tuple[Mapping[str, Any], ...]]
    build: Callable[[ProductContext, tuple[Mapping[str, Any], ...]], Derived]
    links: tuple[str, ...] = ()
    feeds: tuple[str, ...] = ()
    owasp: bool = False
    threat_model: bool = False


def _upstream(selected: Sequence[Mapping[str, Any]]) -> list[dict[str, str]]:
    return ShardSet.identities(selected)[:16]


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value and value != REDACTED else None


def _coverage_gaps(shards: ShardSet, selected: Sequence[Mapping[str, Any]], limit: int = 15) -> list[str]:
    gaps: list[str] = []
    for row in shards.coverage(selected):
        if row["status"] != "complete":
            gaps.append(f"{row['index']}/{row['shard_id']}: {row['area']}: {row['status']}: "
                        f"{str(row['gap'] or 'no reason published')}")
    return bounded_gaps(list(dict.fromkeys(gaps)), limit=limit)


def _finish(derived: Derived, query_set: str, *, unavailable: str | None = None) -> Derived:
    """Attach the query-set coverage row; zero facts is never reported as complete."""
    if unavailable is not None:
        derived.entities.clear()
        derived.relations.clear()
        derived.gap(unavailable)
        derived.coverage.append((query_set, "unavailable", unavailable))
    elif not derived.entities:
        reason = "; ".join(bounded_gaps(derived.gaps, limit=2, characters=150)) or \
            "accepted inputs contained no subject for this query set"
        derived.gap(f"no {query_set} fact was derivable: {reason}")
        derived.coverage.append((query_set, "partial", derived.gaps[-1]))
    else:
        stale = [gap for gap in derived.gaps if _STALE_GAP.match(gap)]
        gaps = [*stale, *(gap for gap in derived.gaps if gap not in stale)]
        derived.coverage.append((query_set, "stale" if stale else "partial" if derived.gaps else "complete",
                                 "; ".join(bounded_gaps(gaps, limit=5, characters=190)) or None))
    derived.count("facts", len(derived.entities))
    return derived


def _link_shard(context: ProductContext, family: str) -> tuple[Mapping[str, Any], ...]:
    shard = context.links.get(family)
    return (shard,) if shard is not None else ()


def sanitizer_readiness(snapshot: str, accepted: Mapping[str, Any], max_facts: int) -> Derived:
    """Whitelist build evidence into the existing inventory, not runtime sanitizer verification."""
    derived = Derived()
    area = "sanitizer-readiness"
    if accepted.get("status") != "accepted":
        reason = str(accepted.get("reason") or "no admitted sanitizer summary")
        derived.gap(reason)
        derived.coverage.append((area, "unavailable", reason))
        derived.count("rows", 0)
        return derived
    summary = accepted["summary"]
    sanitizers = sorted({name for flag in summary["flags"] if flag.startswith("-fsanitize=")
                         for name in flag.split("=", 1)[1].split(",")})
    if not sanitizers or not set(sanitizers) <= {"address", "undefined"}:
        raise ValueError("sanitizer summary has no supported instrumentation selection")
    required = summary["settings"]["required_evidence"]
    units = sorted([(item, "built") for item in summary["units"]]
                   + [(item, "omitted") for item in summary["omitted_units"]]
                   + [(item, "not_applicable") for item in summary["not_applicable_units"]],
                   key=lambda pair: pair[0]["build_unit_id"])
    for unit, disposition in units:
        unit_id = unit["build_unit_id"]
        catalogued = disposition == "built" and "outputs_sha256" in unit
        outputs = unit.get("outputs", ()) if catalogued else ()
        unit_gaps = list(unit.get("gaps", ()))
        for gap in unit_gaps:
            derived.gap(f"{unit_id}: {gap}")
        blockers = list(unit.get("readiness_blockers", ()))
        if disposition == "built":
            if unit.get("build_completed") is not True:
                blockers.append("successful build replay completion is unproven")
            if catalogued and unit.get("catalog_complete") is not True:
                blockers.append("output catalog completeness is unproven")
            if catalogued and not unit.get("workspace_manifest"):
                blockers.append("a complete workspace manifest is unavailable")
        for sanitizer in sanitizers:
            if len(derived.entities) >= max_facts:
                continue
            gaps = list(blockers)
            resolved = [output for output in outputs if output["evidence"]["evidence_status"] == "resolved"]
            referenced = [output for output in resolved
                          if output["evidence"]["sanitizers"][sanitizer]["runtime_referenced"]]
            linked = [output for output in outputs if output["kind"] in {"executable", "shared-library"}]
            proven = all(output["evidence"]["evidence_status"] == "resolved"
                         and output["evidence"]["sanitizers"][sanitizer]["runtime_referenced"]
                         for output in linked) if linked else bool(referenced)
            if disposition == "not_applicable":
                status = "not_applicable"
            elif disposition == "omitted":
                status = "unavailable"
                gaps.append("native build unit was not rebuilt because the configured unit bound was reached")
            elif not catalogued:
                status = "unavailable"
            elif not blockers and proven and len(resolved) == len(outputs):
                status = "ready"
            else:
                status = "partial"
                if not proven:
                    gaps.append(f"{sanitizer} runtime references do not establish instrumentation for this unit")
                if len(resolved) != len(outputs):
                    gaps.append("runtime-reference counts are unknown for one or more catalogued outputs")
            if status in {"partial", "unavailable"} and not gaps:
                gaps.append("sanitizer build evidence is incomplete")
            identity = LogicalIdentity.derive(EntityKind.COVERAGE_CELL, snapshot, {
                "record_type": "sanitizer_readiness", "build_unit_id": unit_id, "sanitizer": sanitizer,
                "handoff_sha256": accepted["handoff_sha256"]})
            payload = {
                "record_type": "sanitizer_readiness", "job_id": "job_sanitizer_build",
                "build_unit_id": unit_id, "sanitizer": sanitizer, "required": sanitizer in required,
                "status": status, "terminal_status": unit.get("terminal_status"),
                "instrumented": unit.get("instrumented"), "runtime_verification": "not_performed",
                "build_completed": unit.get("build_completed"), "catalog_complete": unit.get("catalog_complete"),
                "output_count": len(outputs) if catalogued else None,
                "runtime_referenced_output_count": len(referenced) if catalogued and len(resolved) == len(outputs)
                else None,
                "unresolved_output_count": len(outputs) - len(resolved) if catalogued else None,
                "outputs_sha256": unit.get("outputs_sha256"), "receipt_fingerprint": unit.get("receipt_fingerprint"),
                "recipe_identity": unit.get("recipe_identity"), "family": unit.get("family"),
                "image_id": (unit.get("image") or {}).get("image_id"),
                "reason": unit.get("reason"), "gaps": bounded_gaps(gaps), "unit_gaps": bounded_gaps(unit_gaps),
                **{key: accepted[key] for key in ("run_id", "attempt_id", "source_fingerprint", "handoff_sha256",
                                                  "summary_reference", "language_build_handoff_sha256")},
            }
            derived.entities.append(EntityRecord(identity, f"{unit_id}:{sanitizer}",
                                                 f"{unit_id} {sanitizer} build readiness",
                                                 f"sanitizer build {unit_id} {sanitizer} {status}", payload))
            for gap in gaps:
                derived.gap(f"{unit_id}/{sanitizer}: {gap}")
    omitted = len(units) * len(sanitizers) - len(derived.entities)
    if omitted:
        derived.gap(f"truncated: {omitted} sanitizer readiness row(s) exceeded the configured fact bound")
    if not units:
        derived.gap("accepted sanitizer summary contains no build units")
    derived.coverage.append((area, "partial" if derived.gaps else "complete",
                             "; ".join(bounded_gaps(derived.gaps, limit=5)) or None))
    derived.count("rows", len(derived.entities))
    derived.count("omitted_rows", omitted)
    return derived


# --- artifact inventory ---------------------------------------------------------------------------------

def _select_artifact_inventory(shards: ShardSet) -> tuple[Mapping[str, Any], ...]:
    return (*shards.select(index="artifacts"), *shards.select(index="build", job=CATALOG))


def _build_units(shards: ShardSet) -> dict[str, str]:
    return {row["native_id"]: row["identity"]
            for row in shards.entities(shards.select(index="build", job=CATALOG), kinds=("build_action",))}


def _build_artifact_inventory(context: ProductContext, selected: tuple[Mapping[str, Any], ...]) -> Derived:
    derived, shards, name = Derived(), context.shards, "artifact_inventory"
    catalogs = shards.select(index="artifacts", prefix="catalog-")
    if not catalogs:
        return _finish(derived, name, unavailable="artifact index is unavailable: no accepted "
                                                  "job_artifact_indexing catalog shards")
    units = _build_units(shards)
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in shards.entities(catalogs, kinds=ARTIFACT_KINDS):
        grouped[str(row["payload"].get("build_unit_id") or "unknown")].append(row)
    members: dict[str, int] = defaultdict(int)
    for relation in shards.relations(shards.select(index="artifacts", prefix="members-"),
                                     kinds=(RelationKind.CONTAINS.value,)):
        members[relation["source_id"]] += 1
    coverage_gaps = _coverage_gaps(shards, shards.select(index="artifacts"))
    for unit in sorted(grouped)[:context.max_facts]:
        rows = sorted(grouped[unit], key=lambda row: row["identity"])
        families: dict[str, int] = defaultdict(int)
        formats: dict[str, int] = defaultdict(int)
        for row in rows:
            families[row["kind"]] += 1
            formats[str(row["payload"].get("kind") or "unknown")] += 1
        unrecognized = families.get("build_artifact", 0)
        gaps = [f"unrecognized_format: {unrecognized} artifact(s) have no specific artifact family"] \
            if unrecognized else []
        derived.entities.append(fact(
            context.snapshot, name, context.rule_version, {"build_unit": unit},
            name=f"artifact inventory {unit}", text=f"artifact inventory build unit {unit} " + " ".join(sorted(formats)),
            subject_identity=units.get(unit), status="partial" if gaps else "complete", gaps=gaps,
            basis="accepted artifact catalog and archive-member shards", upstream=_upstream(catalogs),
            result={"build_unit_id": unit, "artifact_count": len(rows), "by_family": dict(sorted(families.items())),
                    "by_format": dict(sorted(formats.items())),
                    "archive_member_count": sum(members.get(row["identity"], 0) for row in rows),
                    "artifacts": [{"identity": row["identity"], "name": row["name"], "kind": row["kind"],
                                   "format": row["payload"].get("kind"), "sha256": row["payload"].get("sha256"),
                                   "size_bytes": row["payload"].get("size_bytes")} for row in rows[:40]],
                    "artifacts_truncated": max(0, len(rows) - 40)}))
    if len(grouped) > context.max_facts:
        derived.gap(f"truncated: {len(grouped) - context.max_facts} build unit(s) exceeded the fact bound")
    for unit in sorted(set(units) - set(grouped))[:10]:
        derived.gap(f"build unit {unit}: no produced artifact was catalogued")
    for gap in coverage_gaps:
        derived.gap(gap)
    return _finish(derived, name)


# --- build provenance -----------------------------------------------------------------------------------

def _select_build_provenance(shards: ShardSet) -> tuple[Mapping[str, Any], ...]:
    return (*shards.select(index="artifacts"), *shards.select(index="build"), *shards.select(index="build_security"),
            *shards.select(index="observations", prefix="artifact-security"),
            *shards.select(index="source", job=CATALOG))


def _build_build_provenance(context: ProductContext, selected: tuple[Mapping[str, Any], ...]) -> Derived:
    derived, shards, name = Derived(), context.shards, "build_provenance"
    catalogs = shards.select(index="artifacts", prefix="catalog-")
    if not catalogs:
        return _finish(derived, name, unavailable="build provenance is unavailable: no accepted artifact catalog "
                                                  "shards to anchor a source/build/artifact chain")
    link_shards = _link_shard(context, "representation")
    generated: dict[str, list[dict[str, Any]]] = defaultdict(list)
    compiles: dict[str, list[str]] = defaultdict(list)
    links_into: dict[str, list[str]] = defaultdict(list)
    for relation in shards.relations((*shards.select(index="artifacts"), *shards.select(index="build")), kinds=(
            RelationKind.GENERATED_FROM.value, RelationKind.COMPILES_TO.value, RelationKind.LINKS_INTO.value)):
        if relation["kind"] == RelationKind.GENERATED_FROM.value:
            generated[relation["source_id"]].append(relation)
        elif relation["kind"] == RelationKind.COMPILES_TO.value:
            compiles[relation["target_id"]].append(relation["source_id"])
        else:
            links_into[relation["target_id"]].append(relation["source_id"])
    same_as: dict[str, list[dict[str, Any]]] = defaultdict(list)
    equivalent: dict[str, str] = {}
    for relation in shards.relations(link_shards, kinds=(RelationKind.SAME_AS.value,)):
        same_as[relation["target_id"]].append(relation)
        if relation["exact"]:
            equivalent[relation["source_id"]] = relation["target_id"]
    observed: dict[str, list[str]] = defaultdict(list)
    for relation in shards.relations(shards.select(index="observations", prefix="artifact-security"),
                                     kinds=(RelationKind.OBSERVED_AT.value,)):
        observed[relation["target_id"]].append(relation["source_id"])
    catalog_ids = set(catalog_sources(context.link_context)[0].values())

    def sources_of(artifact: str) -> tuple[list[str], int]:
        found: list[str] = []
        frontier, seen = [artifact], {artifact}
        for _depth in range(4):
            following: list[str] = []
            for current in frontier:
                for unit in compiles.get(current, ()):
                    for relation in generated.get(unit, ()):
                        source = equivalent.get(relation["target_id"], relation["target_id"])
                        if source in catalog_ids and source not in found:
                            found.append(source)
                for linked in links_into.get(current, ()):
                    if linked not in seen:
                        seen.add(linked)
                        following.append(linked)
            frontier = following
            if not frontier:
                break
        return sorted(found)[:20], max(0, len(found) - 20)

    rows = list(shards.entities(catalogs, kinds=ARTIFACT_KINDS, limit=context.max_facts + 1))
    if len(rows) > context.max_facts:
        rows = rows[:context.max_facts]
        derived.gap(f"truncated: artifact fact bound of {context.max_facts} reached")
    for row in rows:
        identity = row["identity"]
        representations = sorted(same_as.get(identity, ()), key=lambda item: item["source_id"])
        actions = sorted(generated.get(identity, ()), key=lambda item: (-item["confidence"], item["target_id"]))
        sources: list[str] = []
        truncated_sources = 0
        for candidate in [identity, *(item["source_id"] for item in representations if item["exact"])]:
            values, extra = sources_of(candidate)
            sources.extend(value for value in values if value not in sources)
            truncated_sources += extra
        observations = sorted(set(observed.get(identity, ())))
        gaps: list[str] = []
        if not actions:
            gaps.append("missing_capture: no producing build action was attributed to this artifact")
        elif not any(item["exact"] for item in actions):
            gaps.append("ambiguous_producing_action: the receipt did not attribute the artifact to a unique action")
        if not sources:
            gaps.append("missing_source_map: no exact compile-unit to source chain reaches this artifact")
        gaps.append("exact build argv and environment are protected; only command hashes are published")
        fact_record = fact(
            context.snapshot, name, context.rule_version, {"artifact": identity},
            name=f"build provenance {row['name']}",
            text=f"build provenance {row['name']} {row['payload'].get('kind')} {row['payload'].get('build_unit_id')}",
            subject_identity=identity, status="partial" if len(gaps) > 1 else "complete", gaps=gaps,
            basis="accepted GENERATED_FROM, COMPILES_TO and LINKS_INTO relations joined through exact "
                  "representation links", upstream=_upstream((*catalogs, *link_shards)),
            result={"artifact": {"identity": identity, "name": row["name"], "kind": row["kind"],
                                 "build_unit_id": row["payload"].get("build_unit_id"),
                                 "sha256": row["payload"].get("sha256")},
                    "producing_actions": [{"identity": item["target_id"], "exact": item["exact"],
                                           "confidence": item["confidence"], "ambiguity": item["ambiguity"]}
                                          for item in actions[:8]],
                    "producing_actions_truncated": max(0, len(actions) - 8),
                    "representations": [{"identity": item["source_id"], "exact": item["exact"],
                                         "mapping_method": item["payload"].get("mapping_method"),
                                         "confidence": item["confidence"]} for item in representations[:8]],
                    "sources": sources[:20], "sources_truncated": truncated_sources,
                    "link_input_count": len(links_into.get(identity, ())),
                    "observations": observations[:8], "observation_count": len(observations)})
        derived.entities.append(fact_record)
        for target in (*sources[:20], *observations):
            derived.relations.append(RelationRecord(RelationKind.DERIVED_FROM, fact_record.identity.value, target,
                                                    True, 1.0, None, {"query_set": name}))
    for gap in _coverage_gaps(shards, link_shards, 5):
        derived.gap(gap)
    return _finish(derived, name)


# --- dependency advisories and reference intelligence -----------------------------------------------------

def _feed_database(context: ProductContext, feed: str, logical: str) -> tuple[sqlite3.Connection | None, str | None]:
    pin = context.feeds.get(feed) or {}
    if pin.get("status") != "pinned":
        return None, f"{feed} feed is unavailable: {pin.get('reason', 'no pinned snapshot')}"
    from appsec_review.storage.feed_provenance import consume_pin
    try:
        consume_pin(context.run_root, pin)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return None, f"{feed} feed provenance unavailable ({type(exc).__name__}: {exc})"
    path = Path(str(pin["directory"])) / logical
    expected = (pin.get("files") or {}).get(logical)
    if not path.is_file() or expected is None or file_sha256(path) != expected:
        return None, f"{feed} feed identity mismatch for {logical}"
    database = sqlite3.connect(f"file:{path.as_posix()}?mode=ro&immutable=1", uri=True)
    database.row_factory = sqlite3.Row
    return database, None


def published_maven_packages(context: ProductContext) -> tuple[Callable[[str], str | None] | None, str | None]:
    """Looks up whether the pinned OSV index lists a Maven ``group:artifact``, or says why it cannot be asked.

    Reports of malicious packages do not count: an attacker can publish under the name of an in-house library.
    """
    database, problem = _feed_database(context, "osv", REFERENCE_FEED_FILES["osv"])
    if database is None:
        return None, problem
    snapshot = _feed_reference(context, "osv")["snapshot_id"]

    def published(coordinate: str) -> str | None:
        row = database.execute(
            "SELECT min(advisory_id) FROM package WHERE ecosystem = 'Maven' AND name = ? "
            "AND advisory_id NOT LIKE 'MAL-%'", (coordinate,)).fetchone()
        return f"listed as a published package by {row[0]} in OSV snapshot {snapshot}" if row[0] else None

    return published, None


def _feed_reference(context: ProductContext, feed: str) -> dict[str, Any]:
    pin = context.feeds.get(feed) or {}
    return {key: pin.get(key) for key in ("feed_id", "status", "snapshot_id", "manifest_sha256", "published_at",
                                          "stale", "reason")}


# Observation shards whose ``tool_observation`` rows carry scanner-reported package/advisory pairs: the
# evidence-collection scanners, artifact security analysis, and dependency intelligence's model-free NVD
# CPE range lookup of corroborated native releases (``native-advisory``, match_basis ``cpe-range``).
ADVISORY_SCANNER_SHARDS = frozenset({"osv_scanner", "grype", "syft", "artifact-security", "native-advisory",
                                     "library-reachability"})


def _select_dependency_advisories(shards: ShardSet) -> tuple[Mapping[str, Any], ...]:
    return (*shards.select(index="observations", job="job_evidence_collection"),
            *shards.select(index="observations", job="job_artifact_security_analysis"),
            *shards.select(index="observations", job="job_dependency_intelligence"),
            *shards.select(index="observations", job="job_library_reachability"),
            *shards.select(index="inventory", job="job_dependency_intelligence"))


_PURL_OSV_ECOSYSTEM = {
    "cargo": "crates.io", "composer": "Packagist", "gem": "RubyGems", "github": "GitHub Actions",
    "golang": "Go", "maven": "Maven", "npm": "npm", "nuget": "NuGet", "pypi": "PyPI",
}


def _purl_osv_identity(purl: object, fallback_name: object) -> tuple[str | None, str | None, str]:
    """Map a bounded Package URL to OSV ecosystem/name, retaining name-only fallback uncertainty."""
    fallback = str(fallback_name).strip()[:512] if fallback_name is not None else ""
    if not isinstance(purl, str) or not purl.startswith("pkg:") or len(purl) > 4096:
        return None, fallback or None, "name-only"
    body = purl[4:].split("?", 1)[0].split("#", 1)[0]
    package_type, separator, path = body.partition("/")
    if not separator or package_type.casefold() not in _PURL_OSV_ECOSYSTEM:
        return None, fallback or None, "unsupported-purl-type"
    # The version delimiter is the final literal @. Encoded npm scopes therefore remain intact.
    path = path.rsplit("@", 1)[0]
    parts = [unquote(item) for item in path.split("/") if item]
    if not parts:
        return None, fallback or None, "malformed-purl"
    kind = package_type.casefold()
    if kind == "github":
        if len(parts) < 2:
            return None, fallback or None, "malformed-purl"
        name = f"{parts[-2]}/{parts[-1]}"
    elif kind == "maven" and len(parts) >= 2:
        name = f"{parts[-2]}:{parts[-1]}"
    elif kind == "golang":
        name = "/".join(parts)
    elif kind == "npm" and len(parts) >= 2 and parts[-2].startswith("@"):
        name = f"{parts[-2]}/{parts[-1]}"
    else:
        name = parts[-1]
    return _PURL_OSV_ECOSYSTEM[kind], name[:512], "purl-ecosystem-and-name"


RANGE_MATCH_BASIS = "dependency-inventory-osv-range-match"


def _resolved_version(payload: Mapping[str, Any]) -> tuple[str | None, str | None]:
    """``(version, gap)``: the version a dependency's purl resolves, for OSV version matching.

    The inventory's ``version`` field may hold a declared constraint, so only the purl's version
    component counts as resolved, and a different inventory version is a conflict, not a choice.
    """
    purl = payload.get("purl")
    body = purl[4:].split("?", 1)[0].split("#", 1)[0] if isinstance(purl, str) else ""
    path, separator, tail = body.rpartition("@")
    resolved = unquote(tail).strip() if separator and path and "/" not in tail else ""
    if not resolved:
        return None, "version_not_resolved"
    declared = payload.get("version")
    if isinstance(declared, str) and declared.strip() and declared.strip() != resolved:
        return None, "version_identity_conflict"
    return resolved, None


_ASCII_NOCASE = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
_SQL_BATCH_SIZE = 200


def _nocase_key(value: str) -> str:
    """SQLite built-in ``COLLATE NOCASE`` folds ASCII ``A-Z`` to ``a-z`` only."""
    return value.translate(_ASCII_NOCASE)


def _placeholders(count: int) -> str:
    return ",".join("?" * count)


def _format_version_match(verdict: Mapping[str, Any], version: str, matcher_schema: str) -> dict[str, Any]:
    return {
        "matcher": matcher_schema,
        "status": verdict["status"],
        "version": version,
        **({"evidence": verdict["evidence"]} if verdict["evidence"] else {}),
        **({"gaps": verdict["gaps"]} if verdict["gaps"] else {}),
    }


def _range_match(database: sqlite3.Connection, advisory: str, ecosystem: str, name: str,
                 version: str | None, version_gap: str | None) -> dict[str, Any]:
    """One candidate advisory decided for the resolved version by ``appsec_review.osv_matching``."""
    from appsec_review import osv_matching
    if version is None:
        return {"matcher": osv_matching.SCHEMA, "status": "undetermined", "version": None, "gaps": [version_gap]}
    record = database.execute("SELECT withdrawn, raw_json FROM advisory WHERE id = ?", (advisory,)).fetchone()
    verdict = ({"status": "undetermined", "gaps": ["advisory_record_missing"], "evidence": None} if record is None
               else osv_matching.evaluate_record(record[1], record[0], ecosystem, name, version))
    return _format_version_match(verdict, version, osv_matching.SCHEMA)


def _batch_load_ecosystem_packages(
    database: sqlite3.Connection,
    ecosystem: str,
    names: Sequence[str],
    cache: dict[tuple[str, str], list[tuple[str, str, str]]],
    *,
    max_per_package: int,
) -> None:
    for nocase_name in names:
        cache[(ecosystem, nocase_name)] = []
    rows = database.execute(
        "SELECT DISTINCT p.advisory_id, p.ecosystem, p.name FROM package p "
        f"WHERE p.ecosystem = ? AND (p.name COLLATE NOCASE) IN ({_placeholders(len(names))}) "
        "ORDER BY p.advisory_id, p.name",
        (ecosystem, *names),
    ).fetchall()
    for row in rows:
        advisory_id, matched_ecosystem, matched_name = str(row[0]), str(row[1]), str(row[2])
        bucket = cache.get((ecosystem, _nocase_key(matched_name)))
        if bucket is not None and len(bucket) < max_per_package:
            bucket.append((advisory_id, matched_ecosystem, matched_name))


def _batch_load_name_only_packages(
    database: sqlite3.Connection,
    names: Sequence[str],
    cache: dict[str, list[tuple[str, str, str]]],
    *,
    max_per_package: int,
) -> None:
    for nocase_name in names:
        cache[nocase_name] = []
    rows = database.execute(
        "SELECT DISTINCT p.advisory_id, p.ecosystem, p.name FROM package p "
        f"WHERE (p.name COLLATE NOCASE) IN ({_placeholders(len(names))}) "
        "ORDER BY p.ecosystem, p.advisory_id, p.name",
        tuple(names),
    ).fetchall()
    for row in rows:
        advisory_id, matched_ecosystem, matched_name = str(row[0]), str(row[1]), str(row[2])
        bucket = cache.get(_nocase_key(matched_name))
        if bucket is not None and len(bucket) < max_per_package:
            bucket.append((advisory_id, matched_ecosystem, matched_name))


def _batch_load_advisory_rows(
    database: sqlite3.Connection,
    advisory_ids: Sequence[str],
    cache: dict[str, tuple[Any, ...] | None],
    *,
    full_columns: bool,
) -> None:
    columns = "id, summary, modified, published, withdrawn, raw_json" if full_columns else "id, withdrawn, raw_json"
    for offset in range(0, len(advisory_ids), _SQL_BATCH_SIZE):
        chunk = advisory_ids[offset : offset + _SQL_BATCH_SIZE]
        for advisory_id in chunk:
            cache[advisory_id] = None
        for row in database.execute(
            f"SELECT {columns} FROM advisory WHERE id IN ({_placeholders(len(chunk))})",
            tuple(chunk),
        ).fetchall():
            cache[str(row[0])] = tuple(row)


def _inventory_advisory_pairs(database: sqlite3.Connection, dependencies: Sequence[Mapping[str, Any]], *,
                              max_pairs: int, version_matching: bool = False,
                              _advisory_rows: dict[str, tuple[Any, ...] | None] | None = None,
                              ) -> tuple[list[dict[str, Any]], list[tuple[str, str, str | None]], list[str]]:
    """Attempt bounded OSV package lookup for every heuristic/normalized dependency entity.

    With ``version_matching`` every candidate of a purl-identified dependency is decided against the
    advisory's affected versions and ranges: an affected version is a verified match carrying the
    matched range, an unaffected or withdrawn one is counted and dropped, and an undecided one stays
    the unverified lead it is without version matching, with its named gap.
    """
    pairs: list[dict[str, Any]] = []
    coverage: list[tuple[str, str, str | None]] = []
    gaps: list[str] = []
    indexed: Sequence[str] | None = None
    ecosystem_gaps: dict[str, int] = {}
    osv_module: Any = None
    if version_matching:
        from appsec_review import osv_matching as osv_module
        osv_module.require_index(database)
        indexed = osv_module.indexed_ecosystems(database)

    parsed_dependencies: list[tuple[str, Mapping[str, Any], str, str, str]] = []
    for row in dependencies:
        identity = str(row.get("identity", ""))
        payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else {}
        ecosystem, lookup_name, identity_basis = _purl_osv_identity(payload.get("purl"), payload.get("name"))
        parsed_dependencies.append((identity, payload, ecosystem, lookup_name, identity_basis))

    package_cache: dict[tuple[str, str], list[tuple[str, str, str]]] = {}
    name_only_cache: dict[str, list[tuple[str, str, str]]] = {}
    full_advisory_columns = _advisory_rows is not None
    advisory_cache: dict[str, tuple[Any, ...] | None] = _advisory_rows if _advisory_rows is not None else {}
    verdict_cache: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    max_per_package = max(max_pairs + 1, 1)

    for index, (identity, payload, ecosystem, lookup_name, identity_basis) in enumerate(parsed_dependencies):
        area = f"dependency-advisory-lookup:{identity}"
        if not lookup_name:
            reason = "dependency identity has no package name usable for OSV lookup"
            coverage.append((area, "unavailable", reason))
            gaps.append(f"unresolved_dependency_identity: {identity}: {reason}")
            continue
        remaining = max_pairs - len(pairs)
        if remaining <= 0:
            gaps.append(f"truncated: dependency inventory advisory pairs exceeded {max_pairs}")
            coverage.append((area, "unavailable", "dependency advisory pair bound exhausted"))
            continue
        nocase_name = _nocase_key(lookup_name)
        if ecosystem:
            if (ecosystem, nocase_name) not in package_cache:
                batch_names: list[str] = []
                seen_names: set[str] = set()
                for _id, _pl, next_eco, next_name, _basis in parsed_dependencies[index:]:
                    if next_eco != ecosystem or not next_name:
                        continue
                    next_nocase = _nocase_key(next_name)
                    if (ecosystem, next_nocase) in package_cache or next_nocase in seen_names:
                        continue
                    seen_names.add(next_nocase)
                    batch_names.append(next_nocase)
                    if len(batch_names) >= _SQL_BATCH_SIZE:
                        break
                _batch_load_ecosystem_packages(
                    database, ecosystem, batch_names, package_cache, max_per_package=max_per_package
                )
            cached_records = package_cache[(ecosystem, nocase_name)]
        else:
            if nocase_name not in name_only_cache:
                batch_names = []
                seen_names = set()
                for _id, _pl, next_eco, next_name, _basis in parsed_dependencies[index:]:
                    if next_eco or not next_name:
                        continue
                    next_nocase = _nocase_key(next_name)
                    if next_nocase in name_only_cache or next_nocase in seen_names:
                        continue
                    seen_names.add(next_nocase)
                    batch_names.append(next_nocase)
                    if len(batch_names) >= _SQL_BATCH_SIZE:
                        break
                _batch_load_name_only_packages(
                    database, batch_names, name_only_cache, max_per_package=max_per_package
                )
            cached_records = name_only_cache[nocase_name]

        records = cached_records[: remaining + 1]
        truncated = len(records) > remaining
        records = records[:remaining]
        if truncated:
            gaps.append(f"truncated: {identity}: OSV package matches exceeded remaining pair bound {remaining}")
        decided: dict[str, dict[str, Any]] = {}
        if version_matching and ecosystem:
            version, version_gap = _resolved_version(payload)
            if version is not None and any(advisory not in advisory_cache for advisory, _eco, _name in records):
                missing_advisories: list[str] = []
                seen_advisories: set[str] = set()
                for advisory, _eco, _name in records:
                    if advisory not in advisory_cache and advisory not in seen_advisories:
                        seen_advisories.add(advisory)
                        missing_advisories.append(advisory)
                if len(missing_advisories) < _SQL_BATCH_SIZE:
                    for _id, next_payload, next_eco, next_name, _basis in parsed_dependencies[index + 1 :]:
                        if not next_eco or not next_name:
                            continue
                        next_bucket = package_cache.get((next_eco, _nocase_key(next_name)))
                        if not next_bucket or _resolved_version(next_payload)[0] is None:
                            continue
                        for next_adv, _m_eco, _m_name in next_bucket[:max_pairs]:
                            if next_adv not in advisory_cache and next_adv not in seen_advisories:
                                seen_advisories.add(next_adv)
                                missing_advisories.append(next_adv)
                                if len(missing_advisories) >= _SQL_BATCH_SIZE:
                                    break
                        if len(missing_advisories) >= _SQL_BATCH_SIZE:
                            break
                _batch_load_advisory_rows(
                    database,
                    missing_advisories[:_SQL_BATCH_SIZE],
                    advisory_cache,
                    full_columns=full_advisory_columns,
                )
            undecided: dict[str, int] = {}
            for advisory, matched_ecosystem, matched_name in records:
                if version is None:
                    match = {
                        "matcher": osv_module.SCHEMA,
                        "status": "undetermined",
                        "version": None,
                        "gaps": [version_gap],
                    }
                else:
                    verdict_key = (advisory, matched_ecosystem, matched_name, version)
                    verdict = verdict_cache.get(verdict_key)
                    if verdict is None:
                        advisory_row = advisory_cache.get(advisory)
                        if advisory_row is None:
                            verdict = {"status": "undetermined", "gaps": ["advisory_record_missing"], "evidence": None}
                        else:
                            withdrawn = advisory_row[4] if full_advisory_columns else advisory_row[1]
                            raw_json = advisory_row[5] if full_advisory_columns else advisory_row[2]
                            verdict = osv_module.evaluate_record(
                                raw_json, withdrawn, matched_ecosystem, matched_name, version
                            )
                        verdict_cache[verdict_key] = verdict
                    match = _format_version_match(verdict, version, osv_module.SCHEMA)
                decided[advisory] = match
                for gap in match.get("gaps", ()):
                    undecided[gap] = undecided.get(gap, 0) + 1
            for gap, count in sorted(undecided.items()):
                gaps.append(f"{gap}: {identity}: {count} OSV advisory(ies) were not decided for version "
                            f"{version!r} and remain unverified leads")
            incomplete = osv_module.ecosystem_gap(ecosystem, indexed)
            if incomplete is not None:
                ecosystem_gaps[incomplete] = ecosystem_gaps.get(incomplete, 0) + 1
            reasons = sorted({*undecided, *([incomplete] if incomplete else ()),
                              *(["truncated"] if truncated else ())})
            coverage.append((area, "partial" if reasons else "complete",
                             ("OSV version matching is incomplete: " + ", ".join(reasons))[:300] if reasons else None))
        else:
            uncertainty = ("version applicability is not evaluated by the feed index" if ecosystem else
                           "ecosystem and version applicability are unresolved for name-only lookup")
            coverage.append((area, "partial" if records or not ecosystem else "complete",
                             uncertainty if records or not ecosystem else None))
        for advisory, matched_ecosystem, matched_name in records:
            match = decided.get(advisory)
            if match is not None and match["status"] in {"not_affected", "withdrawn"}:
                continue
            verified = match is not None and match["status"] == "affected"
            pairs.append({
                **({"version_match": match} if match is not None else {}),
                "package": str(payload.get("name") or matched_name),
                "version": _text(payload.get("version")), "purl": _text(payload.get("purl")),
                "advisory": advisory, "severity": None,
                "scanner": "dependency-intelligence-osv-lookup", "observation": identity,
                "dependency_identity": identity,
                "lookup_basis": RANGE_MATCH_BASIS if verified else "dependency-inventory-osv-lookup",
                "osv_ecosystem": matched_ecosystem, "osv_package_name": matched_name,
                "identity_basis": identity_basis, "applicability_verified": verified,
                "maximal_exposure": payload.get("maximal_exposure"),
                "resolution_basis": payload.get("resolution_basis"),
            })
    for gap, count in sorted(ecosystem_gaps.items()):
        gaps.append(f"{gap}: {count} dependency(ies) were matched against an OSV index that does not record "
                    "that ecosystem's whole advisory archive; an empty result is not a clean result")
    return pairs, coverage, gaps


def _fixed_versions(raw: str, package: str) -> list[str]:
    try:
        document = json.loads(raw)
    except ValueError:
        return []
    found: list[str] = []
    for affected in document.get("affected", ()) if isinstance(document, Mapping) else ():
        if not isinstance(affected, Mapping) or (affected.get("package") or {}).get("name") != package:
            continue
        for value in affected.get("ranges", ()):
            for event in value.get("events", ()) if isinstance(value, Mapping) else ():
                if isinstance(event, Mapping) and isinstance(event.get("fixed"), str):
                    found.append(event["fixed"][:64])
    return sorted(set(found))[:5]


_CVE_ID = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
CVSS_VERSION_PREFERENCE = ("4.0", "3.1", "3.0", "2.0")
REFERENCE_FEEDS = ("osv", "nvd", "kev", "epss")
REFERENCE_FEED_FILES = {"osv": "index/osv.sqlite", "nvd": "index/nvd.sqlite", "kev": "index/kev.sqlite",
                        "epss": "index/epss.sqlite"}
_MAX_CVES = 4


def advisory_cve_ids(advisory: str, aliases: Sequence[str]) -> list[str]:
    """CVE ids of an advisory: the advisory id itself when it is a CVE, then its OSV aliases."""
    found = [advisory] if _CVE_ID.fullmatch(advisory) else []
    found.extend(item for item in aliases if isinstance(item, str) and _CVE_ID.fullmatch(item))
    return sorted(set(found))


def preferred_cvss(metrics: Sequence[Mapping[str, Any]]) -> Mapping[str, Any] | None:
    """The NVD metric to band by: CVSS v4.0, then v3.1, then v3.0, then v2; primary source first."""
    ranked = [item for item in metrics if isinstance(item, Mapping) and isinstance(item.get("base_score"), (int, float))
              and str(item.get("version")) in CVSS_VERSION_PREFERENCE]
    ranked.sort(key=lambda item: (CVSS_VERSION_PREFERENCE.index(str(item["version"])),
                                  0 if "Primary" in str(item.get("family") or "") else 1,
                                  -float(item["base_score"]), str(item.get("vector"))))
    return ranked[0] if ranked else None


def _reference_joins(context: ProductContext, databases: Mapping[str, sqlite3.Connection | None],
                     feed_gaps: Mapping[str, str | None], cve_ids: Sequence[str], *,
                     _lookup_cache: dict[tuple[str, str], dict[str, Any] | None] | None = None,
                     ) -> tuple[dict[str, Any], list[str]]:
    """Join CVE ids to the pinned NVD, KEV and EPSS indexes; every miss is a named per-join gap."""
    from appsec_review.jobs.job_third_party_data_sync.steps.epss_sync.feed import lookup as epss_lookup
    from appsec_review.jobs.job_third_party_data_sync.steps.kev_sync.feed import lookup as kev_lookup
    from appsec_review.jobs.job_third_party_data_sync.steps.nvd_sync.index import lookup as nvd_lookup
    gaps: list[str] = []
    joined: dict[str, Any] = {"nvd": [], "kev": [], "epss": []}
    status: dict[str, str] = {}
    selected = list(cve_ids)[:_MAX_CVES]
    if len(cve_ids) > _MAX_CVES:
        gaps.append(f"truncated: {len(cve_ids) - _MAX_CVES} CVE alias(es) beyond the per-advisory bound")
    for feed, lookup in (("nvd", nvd_lookup), ("kev", kev_lookup), ("epss", epss_lookup)):
        database = databases.get(feed)
        if not selected:
            status[feed] = "no_cve_identity"
            continue
        if database is None:
            status[feed] = "unavailable"
            gaps.append(f"{feed}_feed_unavailable: {feed_gaps.get(feed)}")
            continue
        status[feed] = "joined"
        if (context.feeds.get(feed) or {}).get("stale"):
            status[feed] = "stale"
            gaps.append(f"{feed}_stale_feed: the pinned {feed.upper()} snapshot is older than the configured "
                        "freshness bound")
        for cve in selected:
            if _lookup_cache is not None and (feed, cve) in _lookup_cache:
                record = _lookup_cache[(feed, cve)]
            else:
                record = lookup(database, cve)
                if _lookup_cache is not None:
                    _lookup_cache[(feed, cve)] = record
            if feed == "kev":
                joined["kev"].append({"cve_id": cve, "listed": record is not None,
                                      **({key: record[key] for key in ("date_added", "due_date",
                                                                       "known_ransomware_use", "vulnerability_name",
                                                                       "catalog_version")} if record else {})})
                continue
            if record is None:
                gaps.append(f"{feed}_identity_mismatch: {cve} is not present in the pinned {feed.upper()} snapshot")
                continue
            if feed == "epss":
                joined["epss"].append({key: record[key] for key in ("cve_id", "epss", "percentile", "score_date",
                                                                    "model_version")})
                continue
            if str(record.get("status") or "").lower() == "rejected":
                gaps.append(f"nvd_rejected_cve: {cve} is Rejected in the pinned NVD snapshot")
            joined["nvd"].append({"cve_id": cve, "status": record["status"], "published": record["published"],
                                  "last_modified": record["last_modified"],
                                  "description": (record["description_en"] or "")[:512] or None,
                                  "cwes": list(record["weaknesses"])[:8], "cvss": list(record["cvss"])[:6],
                                  "raw_sha256": record["raw_sha256"]})
    listed = [item["listed"] for item in joined["kev"]]
    percentiles = [float(item["percentile"]) for item in joined["epss"]]
    cvss = [metric for item in joined["nvd"] for metric in item["cvss"]]
    preferred = preferred_cvss(cvss)
    summary = {"cve_ids": list(selected),
               "kev_listed": True if any(listed) else (False if listed and status.get("kev") != "unavailable"
                                                       else None),
               "epss_max_percentile": max(percentiles) if percentiles else None,
               "max_cvss": max((float(item["base_score"]) for item in cvss
                                if isinstance(item.get("base_score"), (int, float))), default=None),
               "preferred_cvss": dict(preferred) if preferred else None}
    return {**joined, "join_status": status, "summary": summary}, gaps


def _build_dependency_advisories(context: ProductContext, selected: tuple[Mapping[str, Any], ...]) -> Derived:
    derived, shards, name = Derived(), context.shards, "dependency_advisories"
    scanners = [shard for shard in selected if shard.get("shard_id") in ADVISORY_SCANNER_SHARDS]
    dependencies = [shard for shard in selected if shard.get("name") == "inventory"
                    and shard.get("producer", {}).get("job") == "job_dependency_intelligence"]
    if not scanners and not dependencies:
        return _finish(derived, name, unavailable="dependency advisories are unavailable: no accepted dependency "
                                                  "scanner or intelligence shards")
    databases: dict[str, sqlite3.Connection | None] = {}
    feed_gaps: dict[str, str | None] = {}
    for feed_name in REFERENCE_FEEDS:
        databases[feed_name], feed_gaps[feed_name] = _feed_database(context, feed_name, REFERENCE_FEED_FILES[feed_name])
    database, feed_gap = databases["osv"], feed_gaps["osv"]
    feed = _feed_reference(context, "osv")
    references = {feed_name: _feed_reference(context, feed_name) for feed_name in REFERENCE_FEEDS}
    grouped: dict[tuple[str, str | None, str | None, str], dict[str, Any]] = {}
    for row in shards.entities(scanners, kinds=("tool_observation",)):
        for pair in advisory_pairs(row):
            key = (pair["package"], pair["version"], pair["purl"], pair["advisory"])
            entry = grouped.setdefault(key, {**pair, "observations": [], "scanners": set(), "location": None,
                                             "lookup_bases": set(), "dependency_identities": set(),
                                             "inventory_context": []})
            entry["observations"].append(row["identity"])
            entry["scanners"].add(pair["scanner"] or row["shard_id"])
            entry["lookup_bases"].add("scanner-reported-match")
            entry["location"] = entry["location"] or row["location"]
    advisory_rows: dict[str, tuple[Any, ...] | None] = {}
    dependency_rows = list(shards.entities(dependencies, kinds=("dependency_package",)))
    if database is not None:
        inventory_pairs, lookup_coverage, lookup_gaps = _inventory_advisory_pairs(
            database, dependency_rows, max_pairs=context.max_facts,
            version_matching=context.osv_version_matching == "index",
            _advisory_rows=advisory_rows)
        derived.coverage.extend(lookup_coverage)
        derived.gaps.extend(lookup_gaps)
        for pair in inventory_pairs:
            key = (pair["package"], pair["version"], pair["purl"], pair["advisory"])
            entry = grouped.setdefault(key, {**pair, "observations": [], "scanners": set(), "location": None,
                                             "lookup_bases": set(), "dependency_identities": set(),
                                             "inventory_context": []})
            entry["observations"].append(pair["observation"])
            entry["scanners"].add(pair["scanner"])
            entry["lookup_bases"].add(pair["lookup_basis"])
            entry["dependency_identities"].add(pair["dependency_identity"])
            entry["inventory_context"].append({key_name: pair.get(key_name) for key_name in (
                "dependency_identity", "identity_basis", "osv_ecosystem", "osv_package_name",
                "applicability_verified", "maximal_exposure", "resolution_basis")})
            if "version_match" in pair:
                # Flat, so the matched range stays within the shard payload depth bound.
                match = pair["version_match"]
                entry.setdefault("version_matches", []).append({
                    "dependency_identity": pair["dependency_identity"], "matcher": match["matcher"],
                    "index_sha256": (context.feeds.get("osv") or {}).get("files", {}).get(REFERENCE_FEED_FILES["osv"]),
                    "status": match["status"], "version": match["version"], **(match.get("evidence") or {}),
                    **({"gaps": match["gaps"]} if match.get("gaps") else {})})
    elif dependency_rows:
        derived.gap(f"feed_unavailable: {feed_gap}; {len(dependency_rows)} dependency inventory row(s) "
                    "could not be checked against OSV")
    try:
        selected_keys = sorted(grouped, key=lambda item: tuple(str(part) for part in item))[:context.max_facts]
        listed_by_advisory: dict[str, set[str]] = defaultdict(set)
        aliases_by_advisory: dict[str, list[str]] = defaultdict(list)
        fixed_versions_cache: dict[tuple[str, str], list[str]] = {}
        cve_lookup_cache: dict[tuple[str, str], dict[str, Any] | None] = {}
        if database is not None and selected_keys:
            selected_advisories = list(dict.fromkeys(key[3] for key in selected_keys))
            unfetched_advisories = [aid for aid in selected_advisories if aid not in advisory_rows]
            if unfetched_advisories:
                _batch_load_advisory_rows(database, unfetched_advisories, advisory_rows, full_columns=True)
            known_advisories = [aid for aid in selected_advisories if advisory_rows.get(aid) is not None]
            for offset in range(0, len(known_advisories), _SQL_BATCH_SIZE):
                chunk = known_advisories[offset : offset + _SQL_BATCH_SIZE]
                placeholders = _placeholders(len(chunk))
                for row in database.execute(
                    f"SELECT advisory_id, name FROM package WHERE advisory_id IN ({placeholders})",
                    tuple(chunk),
                ).fetchall():
                    listed_by_advisory[str(row[0])].add(str(row[1]))
                for row in database.execute(
                    f"SELECT advisory_id, alias FROM alias WHERE advisory_id IN ({placeholders}) "
                    "ORDER BY advisory_id, alias",
                    tuple(chunk),
                ).fetchall():
                    alias_bucket = aliases_by_advisory[str(row[0])]
                    if len(alias_bucket) < 10:
                        alias_bucket.append(str(row[1])[:64])

        limited_facts: Counter[str] = Counter()
        for key in selected_keys:
            entry = grouped[key]
            package, version, purl, advisory = key
            scanner_reported = "scanner-reported-match" in entry["lookup_bases"]
            versioned = bool(version or purl) and scanner_reported
            gaps = [] if versioned else (["missing_version: the scanner reported a package name only"]
                                         if scanner_reported else [])
            range_matched = RANGE_MATCH_BASIS in entry["lookup_bases"]
            undecided = sorted({gap for match in entry.get("version_matches", ()) for gap in match.get("gaps", ())})
            if undecided and not scanner_reported and not range_matched:
                gaps.append("applicability_unverified: dependency identity matched an OSV package, but OSV version "
                            "matching could not decide the observed version: " + ", ".join(undecided)[:200])
            elif ("dependency-inventory-osv-lookup" in entry["lookup_bases"] and not scanner_reported
                  and not range_matched):
                gaps.append("applicability_unverified: dependency identity matched an OSV package, but this "
                            "index does not evaluate whether the observed version is in an affected range")
            intelligence: dict[str, Any] = {"feed": feed, "advisory_known": None, "aliases": []}
            if database is None:
                gaps.append(f"feed_unavailable: {feed_gap}")
            else:
                record = advisory_rows.get(advisory)
                if record is None:
                    gaps.append("identity_mismatch: advisory is not present in the pinned OSV snapshot")
                    intelligence["advisory_known"] = False
                else:
                    listed = package in listed_by_advisory.get(advisory, ())
                    fixed = fixed_versions_cache.get((advisory, package))
                    if fixed is None:
                        fixed = _fixed_versions(str(record[5] or ""), package)
                        fixed_versions_cache[(advisory, package)] = fixed
                    intelligence.update({
                        "advisory_known": True, "summary": str(record[1] or "")[:512],
                        "modified": record[2], "published": record[3],
                        "withdrawn": record[4], "package_listed": listed,
                        "aliases": list(aliases_by_advisory.get(advisory, ())),
                        "fixed_versions": list(fixed)})
                    if not listed:
                        gaps.append("uncertain_package_identity: the pinned advisory does not list this package name")
                if feed.get("stale"):
                    gaps.append("stale_feed: the pinned OSV snapshot is older than the configured freshness bound")
            cve_ids = advisory_cve_ids(advisory, intelligence["aliases"])
            if not cve_ids:
                gaps.append("no_cve_identity: neither the advisory id nor its OSV aliases name a CVE; NVD, KEV "
                            "and EPSS were not joined")
            joins, join_gaps = _reference_joins(
                context, databases, feed_gaps, cve_ids, _lookup_cache=cve_lookup_cache
            )
            gaps.extend(join_gaps)
            limited_facts.update(feed_name for feed_name, state in joins["join_status"].items()
                                 if state in {"unavailable", "stale"})
            # The joins sit at the top of ``result`` so that nested CVSS metrics stay within the
            # shard payload depth bound (retrieval sanitizes deeper values to "<truncated>").
            reference = {"cve_ids": cve_ids, "nvd": joins["nvd"], "kev": joins["kev"], "epss": joins["epss"],
                         "join_status": joins["join_status"], "reference_summary": joins["summary"],
                         "feeds": references}
            subject = (sorted(entry["dependency_identities"])[0] if entry["dependency_identities"] else
                       package_identity(context.snapshot, package, version, purl).value)
            lookup_bases = sorted(entry["lookup_bases"])
            record_fact = fact(
                context.snapshot, name, context.rule_version,
                {"package": package, "version": version, "purl": purl, "advisory": advisory},
                name=f"{package} {advisory}", text=f"dependency advisory {package} {version or ''} {advisory}",
                subject_identity=subject, location=entry["location"], status="partial" if gaps else "complete",
                gaps=gaps, basis="accepted scanner match and/or dependency-inventory package identity joined to "
                                 "the pinned OSV snapshot and, by CVE id from the advisory id or its OSV aliases, "
                                 "to pinned NVD, KEV and EPSS snapshots; " + (
                                     "inventory lookup decides version applicability against the advisory's "
                                     "affected versions and ranges where the ordering is implemented"
                                     if context.osv_version_matching == "index" else
                                     "inventory lookup does not evaluate version applicability") +
                                 " and every joined record is reference context, never target evidence",
                upstream=_upstream((*scanners, *dependencies, *_link_shard(context, "package_advisory"))),
                result={"package": package, "version": version, "purl": purl, "advisory": advisory,
                        "advisory_identity": advisory_identity(context.snapshot, advisory).value,
                        "severity": entry["severity"], "scanners": sorted(str(item) for item in entry["scanners"]),
                        "match_exact": versioned, "lookup_bases": lookup_bases,
                        "applicability_verified": scanner_reported or range_matched,
                        "dependency_inventory": entry["inventory_context"][:8],
                        **({"version_matches": sorted(
                            entry["version_matches"],
                            key=lambda item: (item["status"], item["dependency_identity"]))[:8]}
                           if entry.get("version_matches") else {}),
                        "observations": sorted(set(entry["observations"]))[:8],
                        "observation_count": len(set(entry["observations"])), "intelligence": intelligence,
                        **reference})
            derived.entities.append(record_fact)
            for observation in sorted(set(entry["observations"])):
                derived.relations.append(RelationRecord(RelationKind.DERIVED_FROM, record_fact.identity.value,
                                                        observation, True, 1.0, None, {"query_set": name}))
    finally:
        for connection in databases.values():
            if connection is not None:
                connection.close()
    if len(grouped) > context.max_facts:
        derived.gap(f"truncated: {len(grouped) - context.max_facts} package/advisory pair(s) exceeded the fact bound")
    for feed_name in REFERENCE_FEEDS:
        prefix = "" if feed_name == "osv" else f"{feed_name}_"
        affected = len(selected_keys) if feed_name == "osv" else limited_facts[feed_name]
        scope = f"{affected} of {len(selected_keys)} dependency advisory fact(s) affected"
        if databases[feed_name] is None:
            derived.gap(f"{prefix}feed_unavailable: {scope}; {feed_gaps[feed_name]}")
        elif (context.feeds.get(feed_name) or {}).get("stale"):
            derived.gap(f"{prefix}stale_feed: {scope}; the pinned {feed_name.upper()} snapshot is older than the "
                        "configured freshness bound")
    for gap in _coverage_gaps(shards, (*scanners, *dependencies)):
        derived.gap(gap)
    return _finish(derived, name)


def cwe_ids(payload: Mapping[str, Any]) -> list[str]:
    """CWE identifiers a producer attached to an observation's rule metadata."""
    found: list[str] = []

    def visit(value: Any, depth: int = 0) -> None:
        if depth > 4:
            return
        if isinstance(value, str):
            found.extend(f"CWE-{int(match)}" for match in _CWE.findall(value))
        elif isinstance(value, (list, tuple)):
            for item in value[:50]:
                visit(item, depth + 1)
        elif isinstance(value, Mapping):
            for item in list(value.values())[:50]:
                visit(item, depth + 1)
    mapping = payload.get("rule_mapping")
    visit(mapping.get("cwe") if isinstance(mapping, Mapping) else None)
    rule = payload.get("rule")
    if isinstance(rule, Mapping):
        properties = rule.get("properties")
        visit(properties.get("tags") if isinstance(properties, Mapping) else None)
    return sorted(set(found))


def cwe_attributes(raw: Any) -> dict[str, str]:
    """Bounded CWE attributes (``abstraction``, ``status``) the MITRE normalizer stored for a weakness."""
    try:
        value = json.loads(raw) if isinstance(raw, str) else {}
    except ValueError:
        return {}
    return {key: str(value[key])[:64] for key in ("abstraction", "status")
            if isinstance(value, Mapping) and isinstance(value.get(key), str)}


def _select_reference(shards: ShardSet) -> tuple[Mapping[str, Any], ...]:
    return shards.select(index="observations")


def _build_reference_intelligence(context: ProductContext, selected: tuple[Mapping[str, Any], ...]) -> Derived:
    derived, shards, name = Derived(), context.shards, "reference_intelligence"
    if not selected:
        return _finish(derived, name, unavailable="reference intelligence is unavailable: no accepted observation "
                                                  "shards carry weakness or advisory identities")
    grouped: dict[str, dict[str, Any]] = {}
    for row in shards.entities(selected, kinds=("tool_observation",)):
        for cwe in cwe_ids(row["payload"]):
            entry = grouped.setdefault(cwe, {"observations": [], "tools": set(), "rules": set()})
            entry["observations"].append(row["identity"])
            entry["tools"].add(str(row["payload"].get("tool_id") or row["payload"].get("producer") or row["shard_id"]))
            entry["rules"].add(row["name"])
    database, feed_gap = _feed_database(context, "mitre", "index/mitre.sqlite")
    feed = _feed_reference(context, "mitre")
    if not grouped and database is None:
        return _finish(derived, name, unavailable="reference intelligence is unavailable: accepted observations "
                                                  f"carry no CWE identity and {feed_gap}")
    try:
        for cwe in sorted(grouped, key=lambda value: int(value.split("-")[1]))[:context.max_facts]:
            entry = grouped[cwe]
            gaps: list[str] = []
            weakness: dict[str, Any] = {"feed": feed, "known": None}
            if database is None:
                gaps.append(f"feed_unavailable: {feed_gap}")
            else:
                record = database.execute("SELECT source, object_type, name, modified, raw_json FROM entry "
                                          "WHERE external_id = ? ORDER BY source LIMIT 1", (cwe,)).fetchone()
                if record is None:
                    weakness["known"] = False
                    gaps.append("identity_mismatch: weakness is not present in the pinned MITRE snapshot")
                else:
                    weakness.update({"known": True, "name": str(record["name"] or "")[:256],
                                     "source": record["source"], "object_type": record["object_type"],
                                     "modified": record["modified"],
                                     "abstraction": cwe_attributes(record["raw_json"]).get("abstraction")})
                if feed.get("stale"):
                    gaps.append("stale_feed: the pinned MITRE snapshot is older than the configured freshness bound")
            observations = sorted(set(entry["observations"]))
            record_fact = fact(
                context.snapshot, name, context.rule_version, {"weakness": cwe}, name=cwe,
                text=f"reference intelligence {cwe} {weakness.get('name') or ''}",
                status="partial" if gaps else "complete", gaps=gaps,
                basis="CWE identities published in accepted observation rule metadata joined to the pinned MITRE "
                      "snapshot by exact external id", upstream=_upstream(selected),
                result={"weakness_id": cwe, "weakness": weakness, "observation_count": len(observations),
                        "observations": observations[:8], "tools": sorted(entry["tools"])[:10],
                        "rules": sorted(entry["rules"])[:10]})
            derived.entities.append(record_fact)
            for observation in observations:
                derived.relations.append(RelationRecord(RelationKind.DERIVED_FROM, record_fact.identity.value,
                                                        observation, True, 1.0, None, {"query_set": name}))
    finally:
        if database is not None:
            database.close()
    if database is None:
        derived.gap(f"feed_unavailable: {feed_gap}")
    derived.gap("CAPEC and ATT&CK relationships are not normalized by the pinned feed index; only weakness "
                "identities are joined")
    derived.gap("producers that discard weakness identifiers (for example gosec and cppcheck normalizers) "
                "contribute no reference links")
    return _finish(derived, name)


# --- scanner correlation ----------------------------------------------------------------------------------

def _select_scanner_correlation(shards: ShardSet) -> tuple[Mapping[str, Any], ...]:
    return tuple(shard for shard in shards.select(index="observations")
                 if not str(shard.get("shard_id")).startswith(("joern-", "ci_"))
                 and str(shard.get("shard_id")) != "threat-model-stride"
                 and str((shard.get("producer") or {}).get("job") or "") != "job_threat_model_generation")


def _build_scanner_correlation(context: ProductContext, selected: tuple[Mapping[str, Any], ...]) -> Derived:
    derived, shards, name = Derived(), context.shards, "scanner_correlation"
    if not selected:
        return _finish(derived, name, unavailable="scanner correlation is unavailable: no accepted scanner "
                                                  "observation shards")
    leads: dict[tuple[str, str, int], dict[str, Any]] = {}
    unlocated = ambiguous = 0
    for row in shards.entities(selected, kinds=("tool_observation",)):
        payload = row["payload"]
        if classify_observation(payload) != "source_sast":
            derived.count("excluded_non_sast_observations")
            continue
        location = row["location"]
        if location is None:
            unlocated += 1
            continue
        disp = context.source_dispositions.classify(location["path"])
        if context.source_dispositions.configured and disp != FIRST_PARTY:
            derived.count(f"excluded_{disp}_observations")
            continue
        if location["ambiguous"]:
            ambiguous += 1
        tool = str(payload.get("tool_id") or payload.get("tool") or payload.get("producer") or row["shard_id"])
        key = (location["path"], location["file_sha256"], int(location["start_line"]))
        lead = leads.setdefault(key, {"observations": [], "tools": set(), "rules": set(), "severities": set(),
                                      "suppressed": 0, "location": location})
        lead["observations"].append(row["identity"])
        lead["tools"].add(tool)
        lead["rules"].add(row["name"])
        if _text(payload.get("severity")):
            lead["severities"].add(payload["severity"])
        if payload.get("suppressions"):
            lead["suppressed"] += 1
    ordered = sorted(leads, key=lambda key: (-len(leads[key]["tools"]), key))
    for key in ordered[:context.max_facts]:
        lead = leads[key]
        observations = sorted(set(lead["observations"]))
        gaps = ["conflicting_rules: independent tools reported different rules at this line"] \
            if len(lead["tools"]) > 1 and len(lead["rules"]) > 1 else []
        record_fact = fact(
            context.snapshot, name, context.rule_version, {"path": key[0], "file_sha256": key[1], "line": key[2]},
            name=f"{key[0]}:{key[2]}", text=f"scanner lead {key[0]} line {key[2]} " + " ".join(sorted(lead["rules"])),
            subject_path=key[0], location=lead["location"], status="complete", gaps=gaps,
            basis="observations grouped by identical accepted file hash and start line; agreement between tools "
                  "is a review lead, not a confirmed finding", upstream=_upstream(selected),
            result={"line": key[2], "file_sha256": key[1], "independent_tools": len(lead["tools"]),
                    "tools": sorted(lead["tools"])[:10], "rules": sorted(lead["rules"])[:10],
                    "severities": sorted(lead["severities"]), "suppressed_count": lead["suppressed"],
                    "observation_count": len(observations), "observations": observations[:10]})
        derived.entities.append(record_fact)
        for observation in observations[:10]:
            derived.relations.append(RelationRecord(RelationKind.DERIVED_FROM, record_fact.identity.value,
                                                    observation, True, 1.0, None, {"query_set": name}))
    if len(ordered) > context.max_facts:
        derived.gap(f"truncated: {len(ordered) - context.max_facts} located lead(s) exceeded the fact bound")
    if unlocated:
        derived.gap(f"{unlocated} observation(s) have no source location and are reachable through artifact or "
                    "observation queries only")
    if ambiguous:
        derived.gap(f"conflicting_locations: {ambiguous} observation location(s) are explicitly ambiguous")
    for gap in _coverage_gaps(shards, selected):
        derived.gap(f"scanner coverage: {gap}")
    return _finish(derived, name)


# --- CI trust ---------------------------------------------------------------------------------------------

_SENSITIVE_CATEGORIES = (
    "permission-or-authorization", "privileged-runner-or-isolation", "secret-or-credential-exposure",
    "release-or-signing-integrity", "approval-or-protection-bypass", "artifact-or-cache-poisoning",
    "dependency-or-provenance-integrity", "unsafe-pipeline-command-execution",
)


def _select_ci_trust(shards: ShardSet) -> tuple[Mapping[str, Any], ...]:
    return (*shards.select(index="observations", prefix="ci_"), *shards.select(index="evidence", prefix="ci_"),
            *shards.select(index="history", prefix="change-context"))


def _build_ci_trust(context: ProductContext, selected: tuple[Mapping[str, Any], ...]) -> Derived:
    derived, shards, name = Derived(), context.shards, "ci_trust"
    ci_shards = (*shards.select(index="observations", prefix="ci_"), *shards.select(index="evidence", prefix="ci_"))
    if not ci_shards:
        return _finish(derived, name, unavailable="CI trust is unavailable: no accepted CI configuration shards "
                                                  "(job_ci_configuration_analysis did not publish in this run)")
    workflows: dict[str, dict[str, Any]] = {}
    for row in shards.entities(ci_shards, kinds=("tool_observation", "finding_package")):
        location = row["location"]
        if location is None:
            continue
        workflow = workflows.setdefault(location["path"], {
            "categories": defaultdict(lambda: {"count": 0, "findings": []}), "observations": 0, "tools": set(),
            "jobs": set(), "location": location})
        if row["kind"] == "finding_package":
            entry = workflow["categories"][row["name"]]
            entry["count"] += 1
            if len(entry["findings"]) < 5:
                entry["findings"].append({"identity": row["identity"], "line": location["start_line"]})
        else:
            workflow["observations"] += 1
            workflow["tools"].add(str(row["payload"].get("tool_id") or row["shard_id"]))
            if _text(row["payload"].get("job")):
                workflow["jobs"].add(row["payload"]["job"])
    if not workflows:
        ci_statuses = context.unit_statuses.get("job_ci_configuration_analysis") or {}
        analysis_statuses = [status for unit_id, status in ci_statuses.items()
                             if str(unit_id).startswith("ci_analysis.")]
        coverage_rows = shards.coverage(ci_shards)
        findings_complete = any(row["shard_id"] == "ci_findings" and row["status"] == "complete"
                                for row in coverage_rows)
        scanner_unrun = all(row["status"] == "unavailable" and not row["gap"]
                            for row in coverage_rows if row["shard_id"] != "ci_findings")
        ci_not_applicable = (
            (bool(analysis_statuses) and all(s in {"NOT_APPLICABLE", "SKIPPED_NA", "SKIPPED"}
                                             for s in analysis_statuses))
            or (findings_complete and scanner_unrun)
        )
        if ci_not_applicable:
            derived.count("facts", 0)
            derived.count("not_applicable", 1)
            derived.coverage.append((name, "complete",
                                     "not_applicable: target contains no CI workflow definitions"))
            return derived
    deployments = sum(1 for _row in shards.entities(shards.select(index="history", prefix="change-context"),
                                                    kinds=("deployment_event",)))
    for path in sorted(workflows)[:context.max_facts]:
        workflow = workflows[path]
        categories = {category: value for category, value in sorted(workflow["categories"].items())}
        untrusted = "untrusted-trigger-execution" in categories
        sensitive = [category for category in _SENSITIVE_CATEGORIES if category in categories]
        gaps = ["dynamic expressions and reusable or external workflows are not resolved",
                "ci-to-build mapping unavailable: CI records carry no build-unit, artifact or deployment identity"]
        record_fact = fact(
            context.snapshot, name, context.rule_version, {"workflow": path, "file_sha256":
                                                            workflow["location"]["file_sha256"]},
            name=path, text=f"ci trust {path} " + " ".join(categories), subject_path=path,
            location={**workflow["location"], "start_line": 1, "end_line": workflow["location"]["start_line"]}
            if False else workflow["location"], status="partial", gaps=gaps,
            basis="canonical CI findings grouped per workflow definition; co-located categories are review leads, "
                  "not proven trigger-to-privilege paths", upstream=_upstream(ci_shards),
            result={"untrusted_trigger": untrusted, "sensitive_categories": sensitive,
                    "trust_path_candidates": [{"from": "untrusted-trigger-execution", "to": category,
                                               "basis": "same workflow definition"} for category in sensitive]
                    if untrusted else [],
                    "categories": {category: {"finding_count": value["count"], "findings": value["findings"]}
                                   for category, value in categories.items()},
                    "observation_count": workflow["observations"], "tools": sorted(workflow["tools"])[:10],
                    "jobs": sorted(workflow["jobs"])[:10], "deployment_events_in_run": deployments})
        derived.entities.append(record_fact)
        for value in categories.values():
            for finding in value["findings"]:
                derived.relations.append(RelationRecord(RelationKind.DERIVED_FROM, record_fact.identity.value,
                                                        finding["identity"], True, 1.0, None, {"query_set": name}))
    if len(workflows) > context.max_facts:
        derived.gap(f"truncated: {len(workflows) - context.max_facts} workflow(s) exceeded the fact bound")
    derived.gap("ci-to-build mapping unavailable: CI records carry no build-unit, artifact or deployment identity")
    for gap in _coverage_gaps(shards, ci_shards):
        derived.gap(gap)
    return _finish(derived, name)


# --- history context --------------------------------------------------------------------------------------

def _select_history_context(shards: ShardSet) -> tuple[Mapping[str, Any], ...]:
    return (*shards.select(index="history"), *shards.select(index="priority"))


_HISTORY_KEYS = ("change_count", "churn_lines", "relative_churn", "author_count", "top_author_share",
                 "minor_author_count", "fix_change_count", "security_fix_change_count", "repeat_fix_count",
                 "revert_count", "review_bypass_count", "test_touch_share", "young_line_share", "last_change_time",
                 "fix_on_fix_count", "component_id", "is_test")


def _build_history_context(context: ProductContext, selected: tuple[Mapping[str, Any], ...]) -> Derived:
    derived, shards, name = Derived(), context.shards, "history_context"
    history = shards.select(index="history")
    if not history:
        return _finish(derived, name, unavailable="history context is unavailable: no accepted source-history or "
                                                  "change-context shards (missing VCS metadata or job not run)")
    files: dict[str, dict[str, Any]] = {}
    for row in shards.entities(selected, kinds=("history_signal", "hotspot", "change_context_signal",
                                                 "priority_item")):
        location = row["location"]
        if location is None:
            continue
        entry = files.setdefault(location["path"], {"symbols": [], "location": None, "records": []})
        native, payload = row["native_id"], row["payload"]
        if row["kind"] == "history_signal" and native.startswith("file:"):
            entry["history"] = {"identity": row["identity"], **{key: payload.get(key) for key in _HISTORY_KEYS},
                                "sii": payload.get("sii"),
                                "recent_change_count": len(payload.get("recent_changes") or ())}
            entry["location"] = location
        elif row["kind"] == "history_signal" and native.startswith("symbol:"):
            entry["symbols"].append({"identity": row["identity"], "name": row["name"].split("::")[-1][:200],
                                     "start_line": location["start_line"], "end_line": location["end_line"],
                                     "change_count": payload.get("change_count"),
                                     "fix_change_count": payload.get("fix_change_count"),
                                     "sii_rank": (payload.get("sii") or {}).get("rank")})
        elif row["kind"] == "hotspot" and native.startswith("hotspot:file:"):
            entry["hotspot"] = {"identity": row["identity"], "rank": payload.get("rank"),
                                "tier": payload.get("tier"), "score": payload.get("score")}
        elif row["kind"] == "change_context_signal" and native.startswith("file:"):
            entry["change_context"] = {"identity": row["identity"], "rank": payload.get("rank"),
                                       "score": payload.get("score"), "metrics": payload.get("metrics"),
                                       "ownership": (payload.get("details") or {}).get("ownership")}
            entry["location"] = entry["location"] or location
        elif row["kind"] == "priority_item" and native.startswith("file:"):
            entry["priority"] = {"identity": row["identity"], "rank": payload.get("rank"),
                                 "score": payload.get("score")}
        entry["records"].append(row["identity"])
    sources: dict[str, dict[str, Any]] = {}
    for relation in shards.relations(_link_shard(context, "history_code"), kinds=(RelationKind.OBSERVED_AT.value,)):
        sources.setdefault(relation["source_id"], relation)
    candidates = [path for path, entry in files.items() if "history" in entry or "change_context" in entry]

    def order(path: str) -> tuple[Any, ...]:
        rank = ((files[path].get("history") or {}).get("sii") or {}).get("rank")
        return (rank is None, rank or 0, path)
    for path in sorted(candidates, key=order)[:context.max_facts]:
        entry = files[path]
        anchor = (entry.get("history") or entry.get("change_context"))["identity"]
        link = sources.get(anchor)
        gaps: list[str] = []
        if "history" not in entry:
            gaps.append("history signals unavailable for this file; only change-context is published")
        if "change_context" not in entry:
            gaps.append("change-context is unavailable or this file is outside its ranked selection")
        if link is None:
            gaps.append("missing_source_map: the history record is not linked to an accepted source file")
        elif not link["exact"]:
            gaps.append(f"ambiguous source binding: {link['ambiguity']}")
        symbols = sorted(entry["symbols"], key=lambda item: (item["sii_rank"] is None, item["sii_rank"] or 0,
                                                             item["start_line"]))
        record_fact = fact(
            context.snapshot, name, context.rule_version, {"path": path}, name=path,
            text=f"history context {path}", subject_path=path,
            subject_identity=link["target_id"] if link is not None and link["exact"] else None,
            location=entry["location"], status="partial" if gaps else "complete", gaps=gaps,
            basis="accepted history, change-context and priority records for one file; authors are pseudonymous",
            upstream=_upstream((*history, *_link_shard(context, "history_code"))),
            result={"history": entry.get("history"), "hotspot": entry.get("hotspot"),
                    "change_context": entry.get("change_context"), "priority": entry.get("priority"),
                    "symbols": symbols[:8], "symbol_count": len(symbols),
                    "source_binding": None if link is None else {
                        "source_file": link["target_id"], "exact": link["exact"],
                        "mapping_method": link["payload"].get("mapping_method")}})
        derived.entities.append(record_fact)
        for target in sorted(set(entry["records"])):
            derived.relations.append(RelationRecord(RelationKind.DERIVED_FROM, record_fact.identity.value, target,
                                                    True, 1.0, None, {"query_set": name}))
    if len(candidates) > context.max_facts:
        derived.gap(f"truncated: {len(candidates) - context.max_facts} file(s) exceeded the fact bound")
    for gap in _coverage_gaps(shards, history):
        derived.gap(gap)
    return _finish(derived, name)


# --- control evidence -------------------------------------------------------------------------------------

def _select_control_evidence(shards: ShardSet) -> tuple[Mapping[str, Any], ...]:
    return shards.select(index="components")


class _ControlResolver:
    """Reuse only successfully verified full citations during one pinned-publication operation."""

    def __init__(self, resolver: Any):
        self.resolver = resolver
        self.verified: dict[str, Any] = {}

    def resolve(self, citation: Mapping[str, Any], *, component_id: str) -> Mapping[str, Any]:
        key = digest({"component_id": component_id, "citation": citation})
        if key not in self.verified:
            self.verified[key] = self.resolver.resolve(citation, component_id=component_id)
        return self.verified[key]

    def close(self) -> None:
        core = getattr(self.resolver, "core", None)
        if core is not None and hasattr(core, "close"):
            core.close()


def _control_resolver(run_root: Path, snapshot: str, publication: Mapping[str, Any]) -> Any:
    if publication.get("assessment_mode") != "assessment":
        return None
    from appsec_review.owasp_workbench.evidence import EvidenceResolver
    from appsec_review.retrieval.core import RetrievalCore
    from appsec_review.review.scope import accept_manifest
    from appsec_review.storage.shared import safe_path

    upstream = publication["accepted_upstream_manifest"]
    path = safe_path(run_root, upstream["path"])
    from appsec_review.config.timeouts import retrieval_limits
    core = RetrievalCore(run_root.parent, run_root.name, manifest_path=path,
                         manifest_sha256=upstream["sha256"], limits=retrieval_limits(None))
    if core.manifest["target_snapshot"] != snapshot:
        core.close()
        raise ValueError("OWASP publication concerns a different target snapshot")
    return _ControlResolver(EvidenceResolver(core, accept_manifest(run_root, manifest_path=path,
                                                  manifest_sha256=upstream["sha256"]),
                            max_source_lines=publication.get("assessment_bounds", {}).get("max_source_lines", 120)))


def _control_assessment(record: Mapping[str, Any], publication: Mapping[str, Any],
                        reference: Mapping[str, Any], resolver: Any) -> dict[str, Any]:
    """Re-resolve the original references, including the independent review and counterevidence."""
    from appsec_review.owasp_workbench.engine import (
        CONTROL_CWE_IDS, REACH_NOT_SHOWN, control_evidence_references, untrusted_input_reach,
        verified_control_gap_candidate,
    )
    from appsec_review.owasp_workbench.evidence import redact
    from appsec_review.owasp_workbench.observations import (
        ASSESSOR_ONLY, BESIDES, REVIEWER_ONLY, dispute_label, dispute_of, disputed_answer, missing_reviewer_only,
    )

    _DIAGNOSTIC_TOKEN_SPAN = re.compile(
        r"(?<![\w$.-])"
        r"(?P<lhs>"
        r"[A-Z][A-Za-z0-9]*(?:Error|Exception|Exceeded|Failure|Timeout|Gap|Rejected|Blocked|Aborted)"
        r"|(?:model_)?token_(?:cap|limit|budget|count|usage|ceiling|quota)(?:_[a-z0-9_]+)*"
        r"|(?:max_|min_|input_|output_|prompt_|completion_|total_|reasoning_|cached_)+tokens?"
        r")"
        r"(?P<sep>\s*[:=]\s*)"
        r"(?P<rhs>(?!(?:sk_live_|gh[pousr]_|github_pat_|AKIA|Bearer\b))[a-z0-9_.-]{1,64})"
        r"(?![\w$.-])"
    )

    def _redact_preserving_diagnostics(text: str) -> str:
        if "PRIVATE KEY-----" in text:
            return redact(text)[0]
        parts: list[str] = []
        cursor = 0
        for match in _DIAGNOSTIC_TOKEN_SPAN.finditer(text):
            if match.start() > cursor:
                parts.append(redact(text[cursor:match.start()])[0])
            parts.append(match.group(0))
            cursor = match.end()
        if cursor == 0:
            return redact(text)[0]
        if cursor < len(text):
            parts.append(redact(text[cursor:])[0])
        return "".join(parts)

    def clean(value: Any) -> Any:
        if isinstance(value, Mapping):
            return {key: clean(child) for key, child in value.items()}
        if isinstance(value, (list, tuple)):
            return [clean(child) for child in value]
        return _redact_preserving_diagnostics(value) if isinstance(value, str) else value

    citations = control_evidence_references(record)
    evidence, categories = [], {}
    for citation in citations:
        key = digest(citation)
        resolved, reason = False, "qualification citation is not accepted target evidence"
        if resolver is not None and isinstance(citation, Mapping):
            try:
                material = resolver.resolve(citation, component_id=str(record["component_id"]))
                categories[key] = material["category"]
                resolved, reason = True, None
            except (ValueError, OSError, UnicodeError) as exc:
                reason = f"{type(exc).__name__}: {exc}"
        if not isinstance(citation, Mapping):
            reason = "citation is not a typed evidence reference"
        evidence.append({**(dict(citation) if resolved else clean(citation)
                            if isinstance(citation, Mapping) else {}),
                         "resolved": resolved, "resolution_gap": reason})
    unresolved = sum(not item["resolved"] for item in evidence)
    # Prompts never say which models answered; the disposition, the gaps and the disagreements tell what came of it.
    obligations = [{key: value for key, value in item.items() if key != "failure_check"}
                   for item in clean(record.get("obligations") or [])]
    # The saved obligations hold the reviewer's full answer, also when the attempt recorded no observation for it.
    recorded = list(record.get("observations") or ())
    reviewer_only = missing_reviewer_only(str(record.get("row_id")), record.get("obligations") or (), recorded)
    stated = [*recorded, *reviewer_only]
    observations = clean(stated)
    # Validated custody is copied verbatim, not passed through free-text redaction or depth truncation.
    for original, copied in zip(record.get("obligations") or (), obligations, strict=True):
        for assessment, target in ((original, copied),
                (original.get("independent_assessment") or {}, copied.get("independent_assessment") or {})):
            for role in ("supporting", "contradictory"):
                if role in assessment:
                    target[role] = [dict(item) if digest(item) in categories else clean(item)
                                    for item in assessment[role]]
            for original_check, copied_check in zip(assessment.get("citation_checks") or (),
                                                     target.get("citation_checks") or (), strict=True):
                citation = original_check.get("reference")
                if isinstance(citation, Mapping) and digest(citation) in categories:
                    copied_check["reference"] = dict(citation)
    for original, copied in zip(stated, observations, strict=True):
        copied["evidence"] = [dict(item) if digest(item) in categories else clean(item)
                              for item in original.get("evidence") or ()]
    adverse = {item["obligation"]["obligation_id"]: item for item in obligations
               if item.get("final_outcome") == "not_satisfied"}
    # Only one model failed these: only the evidence of that model counts.
    disputed = {(item["obligation"]["obligation_id"], digest(dispute)): disputed_answer(item, dispute)
                for item in obligations if (dispute := dispute_of(item))}
    anchored = []
    for observation in observations:
        obligation = (disputed.get((observation.get("obligation_id"), digest(observation["dispute"])))
                      if observation.get("dispute") else adverse.get(observation.get("obligation_id")))
        contradictions = {digest(item) for item in (obligation or {}).get("contradictory", ())}
        if (isinstance(observation.get("mechanism"), str) and observation["mechanism"].strip()
                and any(digest(item) in contradictions and categories.get(digest(item)) in {
                    "source", "scanner_observation", "static_fact"}
                        for item in observation.get("evidence", ()))):
            anchored.append(observation)
    mode = (record.get("assessment_mode", "qualification")
            if publication.get("assessment_mode") == "assessment" else "qualification")
    # A row with a failure of its own is not marked as a finding of one model only.
    disputes = [item["dispute"] for item in anchored if item.get("dispute")
                and (item["dispute"].get("reason") not in {REVIEWER_ONLY, ASSESSOR_ONLY}
                     or record.get("control_status") == "cannot_verify")]
    eligible = bool(mode == publication.get("assessment_mode") == "assessment"
                    and (record.get("lead_eligible") is True or reviewer_only) and evidence and not unresolved and anchored
                    and record.get("applicability") in {"applicable", "conditional"}
                    and ((record.get("control_status") == "not_satisfied"
                          and record.get("verification_status") in {
                              "independently_assessed", "dissent", "pending", "unresolved"})
                         or (record.get("control_status") == "cannot_verify"
                             and record.get("verification_status") in {"dissent", "unresolved"} and disputes)))
    gaps = clean(list(record.get("gaps") or ()))
    if not evidence:
        gaps.append("assessment_unavailable: no resolving evidence was supplied for this control")
    if unresolved:
        gaps.append(f"validator_gap: {unresolved} citation(s) do not resolve to accepted upstream evidence")
    reach = untrusted_input_reach(record) if record.get("control_status") == "not_satisfied" else None
    return {
        "control_identity": record.get("control_identity"), "component_id": record.get("component_id"),
        "applicability": record.get("applicability"), "control_status": record.get("control_status"),
        "verification_status": record.get("verification_status"), "assessment_mode": mode,
        "lead_eligible": eligible, "production_eligible": eligible, "provisional": True,
        **(
            {"verified_gap": True}
            if (
                verified_control_gap_candidate({**record, "assessment_mode": mode})
                and evidence and not unresolved and reach != REACH_NOT_SHOWN
            )
            else {}
        ),
        **({"untrusted_input": reach} if reach else {}),
        "execution_completion": record.get("execution_completion"),
        "worker_attempt_count": record.get("worker_attempt_count"),
        "reviewer_attempt_count": record.get("reviewer_attempt_count"),
        "shared_answer_count": record.get("shared_answer_count", 0),
        **({"shared_answers": clean(record["shared_answers"])} if record.get("shared_answers") else {}),
        "coverage_completeness": record.get("coverage_completeness"),
        "evidence": evidence, "obligations": obligations, "observations": observations,
        "disagreements": clean(record.get("disagreements") or []),
        "limitations": clean(record.get("limitations") or []), "gaps": gaps,
        "message": "; ".join(dispute_label(item.get("dispute")) + item["mechanism"] for item in anchored)[:1024],
        **({"dispute": dict(disputes[0])} if disputes else {}),
        "interpretation": "analyst-assessed context, never direct vulnerability or component-safety proof",
        # A flaw that was mentioned besides the question is not of the control's kind.
        "rule_cwe": [] if any(item.get("reason") == BESIDES for item in disputes) else list(
            CONTROL_CWE_IDS.get(str(record.get("control_identity", "")).split(":")[-1], ())),
        "evidence_truncated": 0, "unresolved_evidence": unresolved,
        "assessment_bounds": dict(publication.get("assessment_bounds") or {}),
        "accepted_upstream_manifest": dict(publication.get("accepted_upstream_manifest") or {}),
        "workbench_reference": dict(reference),
    }


def _failure_assessment(record: Mapping[str, Any], obligation_ids: Iterable[str], publication: Mapping[str, Any],
                        reference: Mapping[str, Any], resolver: Any) -> dict[str, Any]:
    """The assessment of these failed answers alone: their own evidence, limits, state and reachability."""
    from appsec_review.owasp_workbench.failures import failed_answers, obligation_id, own_record, reach_of

    wanted = set(obligation_ids)
    answers = [item for item in failed_answers(record) if obligation_id(item) in wanted]
    if not wanted or {obligation_id(item) for item in answers} != wanted:
        raise ValueError("OWASP failure names an answer that its accepted row does not hold")
    assessment = _control_assessment(own_record(record, answers), publication, reference, resolver)
    if assessment["control_status"] == "cannot_verify" and (
            reach := reach_of(record.get("control_identity"), answers[0])):
        assessment["untrusted_input"] = reach  # Failed by the reviewer only; the question of reach is the same.
    return assessment


def load_control_assessment(run_root: Path, snapshot: str, result: Mapping[str, Any], *,
                            cache: dict[str, Any] | None = None) -> dict[str, Any]:
    """Expand the immutable authority, not depth-bounded index payloads.

    A caller-owned cache lasts one collection/assembly operation. Publication, shard-row and full
    citation verification is shared across its controls, scoped by run root, snapshot and exact pins.
    """
    from appsec_review.storage.shared import consume_named, safe_path

    reference = result["workbench_reference"]
    caller_supplied_cache = cache is not None
    cache = {} if cache is None else cache
    publication_key = "publication:" + digest({
        "run_root": str(run_root.resolve()), "snapshot": snapshot,
        "path": reference["manifest_path"], "sha256": reference["manifest_sha256"]})
    failure = result.get("failure")
    key = "assessment:" + digest({"publication": publication_key, "reference": reference,
                                  "failure": failure, "failures": result.get("failures")})
    if key in cache:
        return cache[key]
    if publication_key not in cache:
        manifest_path = safe_path(run_root, reference["manifest_path"])
        if file_sha256(manifest_path) != reference["manifest_sha256"]:
            raise ValueError("accepted OWASP workbench manifest identity changed")
        consume_named(run_root, manifest_path, namespace="owasp-shard",
                      expected_sha256=reference["manifest_sha256"])
        publication = json.loads(manifest_path.read_text(encoding="utf-8"))
        if (publication.get("schema") != "appsec-review/owasp-index-manifest/1"
                or publication.get("run_id") != run_root.name):
            raise ValueError("accepted OWASP publication belongs to another run")
        cache[publication_key] = publication
    publication = cache[publication_key]
    matches = [shard for shard in publication.get("shards", ()) if shard.get("family") == "control-result"
               and all(shard.get(key) == reference.get(key) for key in ("shard_id", "path", "sha256"))]
    if len(matches) != 1:
        raise ValueError("control evidence is not a member of its accepted OWASP manifest")
    shard_key = "rows:" + digest({"publication": publication_key,
        "shard": {key: reference[key] for key in ("shard_id", "path", "sha256")}})
    if shard_key not in cache:
        path = safe_path(run_root, reference["path"])
        if file_sha256(path) != reference["sha256"]:
            raise ValueError("accepted OWASP control-result shard changed")
        consume_named(run_root, path, namespace="owasp-shard", expected_sha256=reference["sha256"])
        indexed: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        for row in json.loads(path.read_text(encoding="utf-8")).get("records", ()):
            if not isinstance(row.get("row_id"), str):
                raise ValueError("OWASP control-result row identity is invalid")
            indexed[row["row_id"]].append(row)
        cache[shard_key] = indexed
    rows = cache[shard_key].get(reference["row_id"], ())
    if len(rows) != 1:
        raise ValueError("OWASP control-result identity is missing or ambiguous")
    resolver_key = "resolver:" + publication_key
    try:
        if resolver_key not in cache:
            cache[resolver_key] = _control_resolver(run_root, snapshot, publication)
        if failure:
            value = {**_failure_assessment(rows[0], failure["obligation_ids"], publication, reference,
                                           cache[resolver_key]), "failure": dict(failure)}
        else:
            value = _control_assessment(rows[0], publication, reference, cache[resolver_key])
            value.update({name: result[name] for name in (
                "failures", "failure_count", "failures_without_lead", "failures_beyond_fact_bound") if name in result})
        cache[key] = value
        return value
    finally:
        if not caller_supplied_cache:
            temp_res = cache.get(resolver_key)
            if temp_res is not None and hasattr(temp_res, "close"):
                temp_res.close()


def control_evidence_candidate(record: Mapping[str, Any]) -> bool:
    """Coverage-only rows stay in the workbench ledger, not assessed-subject context."""
    return (record.get("applicability") in {"applicable", "conditional"}
            and record.get("control_status") in {"satisfied", "not_satisfied", "cannot_verify"}
            and (bool(record.get("worker_attempt_count")) or bool(record.get("shared_answer_count"))
                 or record.get("execution_completion") == "reused")
            and any(item.get("obligation", {}).get("supported") is True
                    and item["obligation"].get("subject_id")
                    for item in record.get("obligations") or ()))


def _build_control_evidence(context: ProductContext, selected: tuple[Mapping[str, Any], ...]) -> Derived:
    derived, shards, name = Derived(), context.shards, "control_evidence"
    if context.owasp.get("status") != "accepted":
        return _finish(derived, name, unavailable="control evidence is unavailable: "
                       + str(context.owasp.get("reason", "the OWASP workbench has no accepted index in this run")))
    if context.owasp.get("assessment_mode") != "assessment":
        derived.gap("assessment_unavailable: accepted OWASP publication is qualification-only, not target assessment")
    components = {row["native_id"]: row["identity"]
                  for row in shards.entities(shards.select(index="components"), kinds=("component",))}
    resolver = _control_resolver(context.run_root, context.snapshot, context.owasp)
    try:
        return _build_control_evidence_with_resolver(context, name, derived, components, resolver)
    finally:
        if resolver is not None and hasattr(resolver, "close"):
            resolver.close()


MAX_LISTED_FAILURES = 400


@dataclass(frozen=True)
class _Finding:
    """One failed answer with its copies: the fact that becomes a lead."""

    identity: str
    key: Mapping[str, Any]
    shard: Mapping[str, Any]
    assessment: dict[str, Any]
    copies: Sequence[Any]


def _control_findings(
    context: ProductContext, groups: Sequence[Sequence[Any]], shard_of: Mapping[str, Mapping[str, Any]],
    reference_of: Callable[[Mapping[str, Any], Mapping[str, Any]], dict[str, Any]], resolver: Any,
) -> list[_Finding]:
    from appsec_review.owasp_workbench.failures import obligation_id

    findings = []
    for copies in groups:
        chosen = None
        for item in copies:  # A copy stands in only when the evidence of the stronger one cannot be used.
            shard = shard_of[str(item.record.get("row_id"))]
            value = _failure_assessment(item.record, [obligation_id(answer) for answer in item.answers], context.owasp,
                                        reference_of(shard, item.record), resolver)
            if chosen is None or value["lead_eligible"]:
                chosen = item, shard, value
            if value["lead_eligible"]:
                break
        item, shard, assessment = chosen
        others = sorted(str(copy.record.get("component_id")) for copy in copies)
        assessment["failure"] = {
            **(item.place or {}), "obligation_ids": [obligation_id(answer) for answer in item.answers],
            "components": list(dict.fromkeys([str(item.record.get("component_id")), *others])),
            "answers": [{"component_id": str(copy.record.get("component_id")), "row_id": str(copy.record.get("row_id")),
                         "obligation_id": obligation_id(answer)} for copy in copies for answer in copy.answers],
        }
        identity = LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, context.snapshot,
                                          {"query_set": "control_evidence", "key": item.key}).value
        findings.append(_Finding(identity, item.key, shard, assessment, copies))
    at_place: dict[tuple[Any, ...], list[_Finding]] = defaultdict(list)
    for finding in findings:
        if (place := finding.copies[0].place) and finding.assessment["lead_eligible"]:
            at_place[tuple(place.values())].append(finding)
    for together in at_place.values():
        for finding in together:
            if linked := [{"lead": other.identity, "control_identity": other.assessment["control_identity"]}
                          for other in together if other is not finding]:
                finding.assessment["failure"]["linked"] = linked
    return findings


def _listed_failures(record: Mapping[str, Any], findings: Mapping[tuple[str, str], _Finding]) -> dict[str, Any]:
    """What the summary row says about its findings; it stays a finding itself for those that have no fact.

    A finding whose evidence cannot be used has a fact, but it is no lead.
    """
    from appsec_review.owasp_workbench.failures import failed_answers, obligation_id, place_of, reach_of

    listed, beyond = [], 0
    for answer in failed_answers(record):
        reach = reach_of(record.get("control_identity"), answer)
        finding = findings.get((str(record.get("row_id")), obligation_id(answer)))
        beyond += finding is None
        listed.append({"lead": finding.identity if finding and finding.assessment["lead_eligible"] else None,
                       "obligation_id": obligation_id(answer), **(place_of(answer) or {}),
                       **({"untrusted_input": reach} if reach else {})})
    return {"failures": listed[:MAX_LISTED_FAILURES], "failure_count": len(listed),
            "failures_without_lead": sum(item["lead"] is None for item in listed), "failures_beyond_fact_bound": beyond}


def _build_control_evidence_with_resolver(
    context: ProductContext,
    name: str,
    derived: Derived,
    components: Mapping[str, str],
    resolver: Any,
) -> Derived:
    from appsec_review.owasp_workbench.failures import by_finding, failed_answers, obligation_id, split_failures

    results: list[tuple[Mapping[str, Any], Mapping[str, Any]]] = []
    for shard in context.owasp["shards"]:
        if shard.get("family") != "control-result":
            continue
        path = (context.run_root / str(shard["path"])).resolve()
        if context.run_root.resolve() not in path.parents or file_sha256(path) != shard.get("sha256"):
            raise ValueError("accepted OWASP control-result shard changed")
        from appsec_review.storage.shared import consume_named
        consume_named(context.run_root, path, namespace="owasp-shard", expected_sha256=shard["sha256"])
        for record in json.loads(path.read_text(encoding="utf-8")).get("records", ()):
            results.append((shard, record))
    omitted = sum(not control_evidence_candidate(record)
                  and "not_applicable" not in (record.get("applicability"), record.get("control_status"))
                  for _, record in results)
    if do_not_apply := sum(record.get("control_status") == "not_applicable" for _, record in results):
        derived.count("questions_do_not_apply", do_not_apply)
    results = [pair for pair in results if control_evidence_candidate(pair[1])]
    results.sort(key=lambda pair: (str(pair[1].get("component_id")), str(pair[1].get("control_identity"))))
    if omitted:
        derived.gap(f"assessment_unavailable: {omitted} coverage-only control-result rows retained in the "
                    "workbench ledger; no assessed subject evidence is projected")
    unresolved_total = 0
    projected = results[:context.max_facts]

    def reference_of(shard: Mapping[str, Any], record: Mapping[str, Any]) -> dict[str, Any]:
        return {"family": "control-result", "shard_id": shard.get("shard_id"),
                "manifest_path": context.owasp.get("manifest_path"),
                "manifest_sha256": context.owasp.get("manifest_sha256"),
                "path": shard["path"], "sha256": shard["sha256"], "row_id": record.get("row_id"),
                "query": "query_precomputed query_set=control_evidence"}

    def add_fact(assessment: Mapping[str, Any], shard: Mapping[str, Any], key: Mapping[str, Any], label: str,
                 **fields: Any) -> None:
        evidence, gaps = assessment["evidence"], [*assessment["gaps"], *assessment["limitations"]]
        # Deep custody and obligation trees stay losslessly in the hash-pinned authority. Copying them
        # through sanitize_producer_data's depth limit would silently corrupt typed citations.
        result = {key: value for key, value in assessment.items()
                  if key not in {"evidence", "obligations", "observations", "disagreements"}}
        result["metadata_storage"] = "authoritative_workbench_reference"
        result["evidence"] = [{"source_identity": item.get("source_identity"), "resolved": item["resolved"],
                               "resolution_gap": item["resolution_gap"]} for item in evidence]
        record_fact = fact(
            context.snapshot, name, context.rule_version, key,
            name=f"{assessment['control_identity']} {label}",
            text=f"control evidence {assessment['control_identity']} {label} {assessment['control_status']}",
            subject_identity=components.get(str(assessment["component_id"])),
            status="partial" if gaps else "complete", gaps=gaps,
            basis="accepted OWASP workbench control result; the workbench shard remains the authority and is "
                  "referenced, not copied", upstream=[{"name": "owasp/control-result",
                                                       "shard_id": str(shard.get("shard_id")),
                                                       "sha256": str(shard.get("sha256"))}],
            result=result, **fields)
        derived.entities.append(record_fact)
        for item in evidence:
            if item["resolved"]:
                derived.relations.append(RelationRecord(RelationKind.DERIVED_FROM, record_fact.identity.value,
                                                        item["source_identity"], True, 1.0, None,
                                                        {"query_set": name, "role": "control-evidence"}))

    groups = by_finding(item for _, record in projected for item in split_failures(record))
    room = max(0, context.max_facts - len(projected))
    findings = _control_findings(context, groups[:room], {str(record.get("row_id")): shard for shard, record in projected},
                                 reference_of, resolver)
    finding_of = {(str(copy.record.get("row_id")), obligation_id(answer)): finding
                  for finding in findings for copy in finding.copies for answer in copy.answers}
    split = {str(copy.record.get("row_id")) for group in groups for copy in group}
    answers = sum(len(failed_answers(record)) for _, record in projected)
    leads, unusable = 0, []
    for shard, record in projected:
        assessment = _control_assessment(record, context.owasp, reference_of(shard, record), resolver)
        if str(record.get("row_id")) in split:
            assessment.update(_listed_failures(record, finding_of))
        elif failed_answers(record):
            leads += assessment["lead_eligible"]
            if not assessment["lead_eligible"]:
                unusable.append(f"{assessment['control_identity']} {assessment['component_id']}")
        unresolved_total += assessment["unresolved_evidence"]
        component = str(record.get("component_id"))
        add_fact(assessment, shard, {"row": record.get("row_id"), "control": record.get("control_identity"),
                                     "component": component}, component)
    for finding in findings:
        block = finding.assessment["failure"]
        label = block.get("function") or block["components"][0]
        leads += finding.assessment["lead_eligible"]
        if not finding.assessment["lead_eligible"]:
            unusable.append(f"{finding.assessment['control_identity']} {label}")
        add_fact(finding.assessment, finding.shard, finding.key, label, fact_type="failure",
                 subject_path=block.get("path"))
    beyond = len(groups) - len(findings)
    for label, amount in (("failed_answers", answers), ("failure_leads", leads),
                          ("failures_without_usable_evidence", len(unusable)), ("failures_beyond_fact_bound", beyond),
                          ("failed_answers_merged", answers - leads - len(unusable) - beyond)):
        if amount:
            derived.count(label, amount)
    if unusable:
        derived.gap(f"failure_not_a_lead: {len(unusable)} failed answer(s) have no evidence that can be used, so they "
                    f"are no lead: {', '.join(sorted(unusable)[:10])}")
    if beyond:
        derived.gap(f"truncated: {beyond} failed function(s) exceeded the fact bound; their rows stay one lead each")
    if len(results) > context.max_facts:
        derived.gap(f"truncated: {len(results) - context.max_facts} control result(s) exceeded the fact bound")
    if unresolved_total:
        derived.gap(f"validator_gap: {unresolved_total} evidence citation(s) are free-form and do not resolve to "
                    "accepted retrieval identities")
    if not results:
        derived.gap("assessment_unavailable: the accepted workbench published no assessed subject-bound control results")
    return _finish(derived, name)


# --- symbol links -----------------------------------------------------------------------------------------

def _select_symbol_links(shards: ShardSet) -> tuple[Mapping[str, Any], ...]:
    return (*shards.select(index="analysis", job=CATALOG),
            *shards.select(index="analysis", job="job_cpp_symbol_index", prefix="clangd-"))


def _build_symbol_links(context: ProductContext, selected: tuple[Mapping[str, Any], ...]) -> Derived:
    derived, shards, name = Derived(), context.shards, "symbol_links"
    link_shards = _link_shard(context, "symbol_syntax")
    syntax: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for relation in shards.relations(link_shards, kinds=(RelationKind.DEFINES.value,)):
        syntax[relation["target_id"]].append(relation)
    outgoing: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    incoming: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for relation in shards.relations(selected, kinds=(RelationKind.CALLS.value, RelationKind.REFERENCES.value)):
        outgoing[relation["source_id"]][relation["kind"]] += 1
        incoming[relation["target_id"]][relation["kind"]] += 1
    all_symbols = [row for row in shards.entities(selected, kinds=("symbol",)) if row["location"] is not None]
    if not all_symbols:
        return _finish(derived, name, unavailable="symbol links are unavailable: no accepted symbols with source "
                                                  "locations")
    if context.source_dispositions.configured:
        symbols = []
        for row in all_symbols:
            disp = context.source_dispositions.classify(row["location"]["path"])
            if disp == FIRST_PARTY:
                symbols.append(row)
            else:
                derived.count(f"excluded_{disp}_symbols")
        if not symbols:
            symbols = all_symbols
    else:
        symbols = all_symbols
    # Exactly linked symbols first, then ambiguous, then unlinked; stable by identity within each class.
    def rank(row: Mapping[str, Any]) -> tuple[int, str]:
        links = syntax.get(row["identity"], ())
        return (0 if any(item["exact"] for item in links) else 1 if links else 2, row["identity"])
    unlinked = 0
    for row in sorted(symbols, key=rank)[:context.max_facts]:
        links = sorted(syntax.get(row["identity"], ()), key=lambda item: (-item["confidence"], item["source_id"]))
        location = row["location"]
        gaps: list[str] = []
        if not links:
            unlinked += 1
            gaps.append("no accepted syntax node was linked to this symbol (unsupported language, parse gap or "
                        "generated source)")
        elif not any(item["exact"] for item in links):
            gaps.append("ambiguous: " + str(links[0]["ambiguity"]))
        record_fact = fact(
            context.snapshot, name, context.rule_version, {"symbol": row["identity"]}, name=row["name"],
            text=f"symbol links {row['name']}", subject_identity=row["identity"], location=location,
            status="complete" if links and any(item["exact"] for item in links) else "partial", gaps=gaps,
            basis="accepted symbol locations joined to Tree-sitter syntax nodes; line-only joins stay ambiguous",
            upstream=_upstream((*selected, *link_shards)),
            result={"symbol": {"identity": row["identity"], "name": row["name"],
                               "producer": row["payload"].get("producer") or "declaration-pattern",
                               "kind": row["payload"].get("kind"),
                               "language": row["payload"].get("language") or row["payload"].get("lang"),
                               "source_disposition": context.source_dispositions.classify(location["path"]),
                               "mapping_method": location["mapping_method"]},
                    "definition": {"start_line": location["start_line"], "end_line": location["end_line"],
                                   "start_column": location["start_column"], "end_column": location["end_column"],
                                   "file_sha256": location["file_sha256"]},
                    "syntax_links": [{"ast_node": item["source_id"], "exact": item["exact"],
                                      "confidence": item["confidence"],
                                      "mapping_method": item["payload"].get("mapping_method"),
                                      "syntax_type": item["payload"].get("syntax_type"),
                                      "start_byte": item["payload"].get("start_byte"),
                                      "end_byte": item["payload"].get("end_byte")} for item in links[:4]],
                    "calls_out": outgoing[row["identity"]].get("CALLS", 0),
                    "calls_in": incoming[row["identity"]].get("CALLS", 0),
                    "references_out": outgoing[row["identity"]].get("REFERENCES", 0),
                    "references_in": incoming[row["identity"]].get("REFERENCES", 0)})
        derived.entities.append(record_fact)
        for item in links[:4]:
            derived.relations.append(RelationRecord(
                RelationKind.DERIVED_FROM, record_fact.identity.value, item["source_id"], item["exact"],
                item["confidence"], item["ambiguity"], {"query_set": name}))
    if len(symbols) > context.max_facts:
        derived.gap(f"truncated: {len(symbols) - context.max_facts} symbol(s) exceeded the fact bound")
    if unlinked:
        derived.gap(f"{unlinked} symbol(s) have no linked syntax node")
    if not link_shards:
        derived.gap("symbol-to-syntax link shard is unavailable")
    for gap in _coverage_gaps(shards, link_shards, 5):
        derived.gap(gap)
    derived.gap("unresolved overloads, template instantiations and indirect dispatch are not resolved by this "
                "first-stage product")
    return _finish(derived, name)


def _select_threat_boundaries(shards: ShardSet) -> tuple[Mapping[str, Any], ...]:
    # Citation resolution depends on which admitted producer shards are available, not only
    # the generated document bytes. Include those identities in the derived-shard fingerprint.
    return shards.select(job=(
        CATALOG, "job_artifact_indexing", "job_binary_evidence_indexing", "job_language_build",
        "job_cpp_compiled_analysis", "job_cpp_symbol_index", "job_svf_alias_analysis",
        "job_clang_static_analysis", "job_codeql_analysis", "job_code_graph_index",
        "job_tree_sitter_ast", "job_review_prioritization", "job_dependency_intelligence",
        "job_security_tagging", "job_ci_configuration_analysis", "job_evidence_collection",
        "job_owasp_control_assessment", "job_threat_model_generation",
    ))


def _str_items(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,) if value else ()
    if isinstance(value, (list, tuple, set, frozenset)):
        return tuple(item for item in value if isinstance(item, str) and item)
    return ()


# File, component and document membership is a lookup key, so it is kept whole up to this safety limit; the
# retrieval layer shortens what it shows. The other boundary details are samples with their own counts.
_BOUNDARY_MEMBER_LIMIT = 10_000
_BOUNDARY_LINK_LIMIT = 10_000
_BOUNDARY_TEXT_PATHS = 32
_BOUNDARY_COMPONENT_LINKS = 16
# Model interactions that check a caller or use key material. Their code needs a reviewer without a scanner lead.
_MODEL_CHECK_INTERACTIONS = frozenset({"auth_verify", "secret_read"})
_MODEL_CHECK_REFERENCES = 16


def _locator_span(locator: Any) -> SourceSpan | None:
    """The source span of a model evidence locator, or None when it names no source."""
    from appsec_review.threat_model.contract import SourceSpan
    match = re.fullmatch(r"(.+):([0-9]+)-([0-9]+)(?:#b([0-9]+)-([0-9]+))?@([0-9a-f]{64})",
                         locator) if isinstance(locator, str) else None
    if match is None:
        return None
    try:
        return SourceSpan(match[1], match[6], int(match[2]), int(match[3]),
                          int(match[4]) if match[4] else None, int(match[5]) if match[5] else None)
    except ValueError:
        return None


def _build_threat_boundaries(context: ProductContext, selected: tuple[Mapping[str, Any], ...]) -> Derived:
    """Index generated DFD/threat-model trust boundaries, cross-boundary flows, entry points, and threats."""
    name = "threat_boundaries"
    derived = Derived()
    shards = context.shards
    tm_state = context.threat_model or {}
    # A degraded model is still used; its gaps, on every row and on the shard, say that it is incomplete.
    tm_accepted = tm_state.get("status") in {"accepted", "degraded"}

    doc_shards = shards.select(index="documents", job=CATALOG)
    doc_rows = [
        row for row in shards.entities(doc_shards, kinds=("document_record",))
        if row.get("payload", {}).get("record_type") == "target_document"
        and row.get("payload", {}).get("document_kind") in {"dfd", "threat_model"}
    ]
    comp_rows = list(shards.entities(shards.select(index="components", job=CATALOG), kinds=("component",))) if tm_accepted else []
    components_by_native = {str(row["native_id"]): row["identity"] for row in comp_rows}
    components_by_identity = {row["identity"]: str(row["native_id"]) for row in comp_rows}
    sources_by_location = {
        (str((row.get("location") or {}).get("path")), str((row.get("location") or {}).get("file_sha256"))):
            row["identity"]
        for row in shards.entities(shards.select(index="source", job=CATALOG), kinds=("source_file",))
        if (row.get("location") or {}).get("path")
    } if tm_accepted else {}
    sources_by_path: dict[str, set[str]] = defaultdict(set)
    for (listed_path, _sha), source_identity in sources_by_location.items():
        sources_by_path[listed_path].add(source_identity)

    boundaries: dict[str, dict[str, Any]] = {}
    dfd_doc = tm_state.get("dfd") if tm_accepted and isinstance(tm_state.get("dfd"), Mapping) else {}
    tm_doc = tm_state.get("threat_model") if tm_accepted and isinstance(tm_state.get("threat_model"), Mapping) else {}
    ev_doc = tm_state.get("evidence") if tm_accepted and isinstance(tm_state.get("evidence"), Mapping) else {}
    ev_by_ref: dict[str, Mapping[str, Any]] = {
        str(item["ref"]): item
        for item in (ev_doc.get("references") or tm_doc.get("evidence_references") or ())
        if isinstance(item, Mapping) and isinstance(item.get("ref"), str) and item["ref"]
    }

    elements_by_id: dict[str, Mapping[str, Any]] = {}
    citation_locations: dict[tuple[str, str], Mapping[str, Any] | None] = {}
    for elem in (
        *(dfd_doc.get("elements") or ()),
        *(dfd_doc.get("components") or ()),
        *(dfd_doc.get("nodes") or ()),
        *(tm_doc.get("elements") or ()),
        *(tm_doc.get("components") or ()),
    ):
        if isinstance(elem, Mapping):
            eid = elem.get("id") or elem.get("element_id")
            if isinstance(eid, str) and eid:
                elements_by_id.setdefault(eid, elem)

    def _ensure_boundary(bid: str, *, label: str | None = None, trust_level: str = "boundary", origin: str = "generated_threat_model") -> dict[str, Any]:
        entry = boundaries.get(bid)
        if entry is None:
            entry = {
                "boundary_id": bid,
                "name": (label or bid)[:256],
                "trust_level": trust_level[:64],
                "origin": origin,
                "element_ids": set(),
                "component_ids": set(),
                "entry_points": [],
                "cross_boundary_flows": [],
                "threats": [],
                "source_paths": set(),
                "evidence_paths": set(),
                "source_identities": set(),
                "member_identities": set(),
                "linked_paths": set(),
                "document_paths": set(),
                "evidence_refs": set(),
                "citations": {},
                "projection_gaps": set(),
                "doc_identities": set(),
                "seen_details": defaultdict(set),
            }
            boundaries[bid] = entry
        else:
            if label and entry["name"] == bid:
                entry["name"] = label[:256]
            if trust_level and trust_level != "boundary" and entry["trust_level"] == "boundary":
                entry["trust_level"] = trust_level[:64]
        return entry

    def _model_path(raw_path: str) -> str:
        return normalize_relative_path(re.sub(r"^(?:\.?/)+", "", raw_path.replace("\\", "/")))

    def _record_source_path(raw_path: Any, file_sha: Any, bucket: dict[str, Any], *, direct: bool) -> None:
        if not isinstance(raw_path, str) or not raw_path:
            return
        try:
            norm = _model_path(raw_path)
        except ValueError:
            derived.count("unusable_boundary_source_paths")
            return
        if context.source_dispositions.configured and (
            context.source_dispositions.classify(norm) != FIRST_PARTY
        ):
            derived.count("excluded_non_first_party_boundary_sources")
            return
        bucket["source_paths"].add(norm)
        if direct:
            bucket["evidence_paths"].add(norm)
        if isinstance(file_sha, str) and re.fullmatch(r"[0-9a-f]{64}", file_sha):
            source = sources_by_location.get((norm, file_sha))
            if source:
                bucket["source_identities"].add(source)
                bucket["linked_paths"].add(norm)
        elif len(known := sources_by_path.get(norm, ())) == 1:
            # The model lists member files without a digest. The accepted snapshot holds one record for the path,
            # which links the file; only a cited digest may assign a threat, so it is kept apart.
            bucket["member_identities"].update(known)
            bucket["linked_paths"].add(norm)

    def _collect_evidence(items: Any, bucket: dict[str, Any], *, direct: bool = True) -> None:
        """``direct`` evidence is about the boundary itself, not about an element that merely belongs to it."""
        if not isinstance(items, (list, tuple)):
            return
        for raw_item in items:
            if isinstance(raw_item, str) and raw_item:
                bucket["evidence_refs"].add(raw_item)
                raw_item = ev_by_ref.get(raw_item)
                if raw_item is None:
                    continue
            if isinstance(raw_item, Mapping):
                item = raw_item
                ref = item.get("ref")
                if isinstance(ref, str) and ref:
                    bucket["evidence_refs"].add(ref)
                entity_id = item.get("entity_id")
                publication = item.get("publication") or {}
                location = None
                if isinstance(entity_id, str) and entity_id.startswith("asr:") and isinstance(publication, Mapping):
                    key = (entity_id, str(publication.get("sha256")))
                    if key not in citation_locations:
                        from appsec_review.indexing.store import open_shard
                        found_loc = None
                        for shard in shards.shards:
                            if (shard["sha256"] == publication.get("sha256")
                                    and shard["name"] == publication.get("index")
                                    and shard.get("shard_id", "default") == publication.get("shard_id")
                                    and shard.get("producer", {}).get("job") == publication.get("job")):
                                with open_shard(context.run_root, shard) as database:
                                    found = database.execute(
                                        "SELECT e.identity, l.path, l.file_sha256, l.start_line, l.end_line, l.mapping_method, "
                                        "l.confidence, l.ambiguous "
                                        "FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity "
                                        "WHERE e.identity = ? AND e.kind = ?", (entity_id, item.get("entity_kind"))
                                    ).fetchone()
                                    found_loc = dict(found) if found else None
                                break
                        citation_locations[key] = found_loc
                    location = citation_locations[key]
                    if location is not None:
                        bucket["citations"][entity_id] = {
                            "basis": item.get("basis"), "publication": publication, "locator": item.get("locator"),
                            "mapping_method": location["mapping_method"], "confidence": location["confidence"],
                            "ambiguous": location["ambiguous"],
                        }
                        if entity_id in components_by_identity:
                            bucket["component_ids"].add(components_by_identity[entity_id])
                    else:
                        bucket["projection_gaps"].add(
                            f"citation_unavailable: {entity_id} is not in its hash-pinned admitted shard")
                locator = item.get("locator")
                if (span := _locator_span(locator)) is not None:
                    _record_source_path(span.path, span.file_sha256, bucket, direct=direct)
                elif isinstance(item.get("path"), str) and item.get("path"):
                    _record_source_path(item.get("path"), item.get("file_sha256") or item.get("content_sha256"),
                                        bucket, direct=direct)
                elif location is not None and location.get("path") and location.get("file_sha256"):
                    _record_source_path(location["path"], location["file_sha256"], bucket, direct=direct)

    def _attach_element(elem_id: str, bucket: dict[str, Any], *, include_member: bool) -> None:
        if include_member:
            bucket["element_ids"].add(elem_id)
        elem = elements_by_id.get(elem_id) or {}
        attrs = elem.get("attributes") if isinstance(elem.get("attributes"), Mapping) else {}
        for comp_id in (
            *_str_items(elem.get("component_ids")),
            *_str_items(elem.get("component_id")),
            *_str_items(attrs.get("component_ids")),
            *_str_items(attrs.get("component_id")),
        ):
            bucket["component_ids"].add(comp_id)
        for src_p in (
            *_str_items(elem.get("source_paths")),
            *_str_items(attrs.get("source_paths")),
            *_str_items(attrs.get("source_modules")),
            *_str_items(attrs.get("path")),
        ):
            _record_source_path(src_p, None, bucket, direct=False)
        _collect_evidence(elem.get("evidence"), bucket, direct=False)

    def _retain(bucket: dict[str, Any], field: str, key: str, item: dict[str, Any]) -> None:
        seen = bucket["seen_details"][field]
        if item[key] in seen:
            return
        seen.add(item[key])
        bucket[field].append(item)
        bucket[field].sort(key=lambda value: value[key])
        del bucket[field][16:]

    element_to_boundaries: dict[str, set[str]] = defaultdict(set)
    for raw_b in (
        *(dfd_doc.get("boundaries") or ()),
        *(dfd_doc.get("trust_boundaries") or ()),
        *(tm_doc.get("boundaries") or ()),
        *(tm_doc.get("trust_boundaries") or ()),
    ):
        if not isinstance(raw_b, Mapping):
            continue
        bid = raw_b.get("id") or raw_b.get("boundary_id")
        if not isinstance(bid, str) or not bid:
            continue
        trust = str(raw_b.get("kind") or raw_b.get("trust_level") or raw_b.get("zone") or "trust_boundary")
        b_entry = _ensure_boundary(bid, label=str(raw_b.get("name") or bid), trust_level=trust, origin="generated_threat_model")
        members = (
            raw_b.get("inside")
            or raw_b.get("element_ids")
            or raw_b.get("elements")
            or raw_b.get("node_ids")
            or raw_b.get("members")
            or ()
        )
        for member_id in _str_items(members):
            element_to_boundaries[member_id].add(bid)
            _attach_element(member_id, b_entry, include_member=True)
        _collect_evidence(raw_b.get("evidence"), b_entry)

    flow_to_boundaries: dict[str, set[str]] = defaultdict(set)
    flow_endpoint_boundaries: dict[str, set[str]] = defaultdict(set)
    flows_by_elem: dict[str, list[tuple[str, str]]] = defaultdict(list)
    model_flows = (
        *(dfd_doc.get("flows") or ()),
        *(dfd_doc.get("data_flows") or ()),
        *(dfd_doc.get("interactions") or ()),
        *(tm_doc.get("flows") or ()),
        *(tm_doc.get("data_flows") or ()),
        *(tm_doc.get("interactions") or ()),
    )
    for flow in model_flows:
        if not isinstance(flow, Mapping):
            continue
        flow_id = flow.get("id") or flow.get("flow_id")
        if not isinstance(flow_id, str) or not flow_id:
            continue
        crossed = _str_items(
            flow.get("crosses")
            or flow.get("boundary_ids")
            or flow.get("boundaries")
            or flow.get("boundary_id")
        )
        src_el = str(flow.get("source") or flow.get("source_id") or flow.get("from") or "")
        dst_el = str(flow.get("target") or flow.get("target_id") or flow.get("to") or "")
        if src_el and dst_el:
            flows_by_elem[src_el].append((flow_id, dst_el))
            if dst_el != src_el:
                flows_by_elem[dst_el].append((flow_id, src_el))
        attrs = flow.get("attributes") if isinstance(flow.get("attributes"), Mapping) else {}
        protocol = str(attrs.get("protocol") or flow.get("protocol") or flow.get("interaction") or "unspecified")[:64]
        boundary_ctrl_ev = [
            ctrl["evidence"]
            for ctrl in (attrs.get("boundary_controls") or ())
            if isinstance(ctrl, Mapping) and isinstance(ctrl.get("evidence"), Mapping)
        ]
        for bid in crossed:
            b_entry = _ensure_boundary(bid)
            flow_to_boundaries[flow_id].add(bid)
            if src_el:
                flow_endpoint_boundaries[src_el].add(bid)
            if dst_el:
                flow_endpoint_boundaries[dst_el].add(bid)
            _retain(b_entry, "cross_boundary_flows", "flow_id", {
                    "flow_id": flow_id,
                    "source": src_el,
                    "target": dst_el,
                    "protocol": protocol,
            })
            _collect_evidence(flow.get("evidence"), b_entry)
            if boundary_ctrl_ev:
                _collect_evidence(boundary_ctrl_ev, b_entry)

    inferred_elem_boundaries: dict[str, set[str]] = defaultdict(set)
    for eid, elem in elements_by_id.items():
        if elem.get("kind") == "data_store" and not element_to_boundaries.get(eid):
            for _fid, peer_id in flows_by_elem.get(eid, ()):
                peer_bids = element_to_boundaries.get(peer_id) or flow_endpoint_boundaries.get(peer_id) or set()
                inferred_elem_boundaries[eid].update(peer_bids)
            for bid in sorted(inferred_elem_boundaries.get(eid, ())):
                if bid in boundaries:
                    _attach_element(eid, boundaries[bid], include_member=False)

    def _resolve_elem_boundaries(eid: str) -> set[str]:
        return (
            set(element_to_boundaries.get(eid, ()))
            | set(inferred_elem_boundaries.get(eid, ()))
            | set(flow_endpoint_boundaries.get(eid, ()))
        )

    piece_to_boundaries: dict[str, set[str]] = defaultdict(set)
    for piece in tm_doc.get("pieces") or ():
        if not isinstance(piece, Mapping):
            continue
        pid = piece.get("id")
        pbids = set(_str_items(piece.get("boundary_ids") or piece.get("boundaries")))
        if not pbids:
            for eid in _str_items(piece.get("element_ids")):
                pbids.update(_resolve_elem_boundaries(eid))
        if isinstance(pid, str) and pid and pbids:
            piece_to_boundaries[pid].update(pbids)
        for bid in sorted(pbids):
            b_entry = _ensure_boundary(bid)
            _collect_evidence(piece.get("evidence"), b_entry)

    asset_to_boundaries: dict[str, set[str]] = defaultdict(set)
    for asset in (
        *(tm_doc.get("assets") or ()),
        *(dfd_doc.get("assets") or ()),
    ):
        if not isinstance(asset, Mapping):
            continue
        aid = asset.get("id") or asset.get("asset_id")
        abids = set(_str_items(asset.get("boundary_ids") or asset.get("boundaries")))
        holders = _str_items(asset.get("held_by") or asset.get("element_ids") or asset.get("holders"))
        for holder_id in holders:
            abids.update(_resolve_elem_boundaries(holder_id))
        if isinstance(aid, str) and aid and abids:
            asset_to_boundaries[aid].update(abids)
        for bid in sorted(abids):
            b_entry = _ensure_boundary(bid)
            for holder_id in holders:
                _attach_element(holder_id, b_entry, include_member=False)
            _collect_evidence(asset.get("evidence"), b_entry)

    for role in tm_doc.get("roles") or ():
        if not isinstance(role, Mapping):
            continue
        for bid in _str_items(role.get("boundary_ids") or role.get("boundaries")):
            _collect_evidence(role.get("evidence"), _ensure_boundary(bid))

    for actor in tm_doc.get("actors") or ():
        if not isinstance(actor, Mapping):
            continue
        ext_el = actor.get("external_entity") or actor.get("element_id")
        if isinstance(ext_el, str) and ext_el:
            for bid in sorted(_resolve_elem_boundaries(ext_el)):
                if bid in boundaries:
                    _collect_evidence(actor.get("evidence"), boundaries[bid])

    for assumption in tm_doc.get("assumptions") or ():
        if not isinstance(assumption, Mapping):
            continue
        asmp_bids: set[str] = set()
        for subj in _str_items(assumption.get("subject_ids")):
            if subj in boundaries:
                asmp_bids.add(subj)
            asmp_bids.update(_resolve_elem_boundaries(subj))
            asmp_bids.update(flow_to_boundaries.get(subj, ()))
            asmp_bids.update(asset_to_boundaries.get(subj, ()))
        for bid in sorted(asmp_bids):
            if bid in boundaries:
                _collect_evidence(assumption.get("evidence"), boundaries[bid])

    mitigations_by_threat: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for mit in (
        *(tm_doc.get("mitigations") or ()),
        *(dfd_doc.get("mitigations") or ()),
    ):
        if not isinstance(mit, Mapping):
            continue
        for tid in _str_items(mit.get("threat_ids") or mit.get("threat_id")):
            mitigations_by_threat[tid].append(mit)
        for bid in _str_items(mit.get("boundary_ids") or mit.get("boundaries") or mit.get("boundary_id")):
            _collect_evidence(mit.get("evidence"), _ensure_boundary(bid))

    entry_point_boundaries: dict[str, set[str]] = defaultdict(set)
    entry_points = (
        *(tm_doc.get("entry_points") or ()),
        *(tm_doc.get("entrypoints") or ()),
        *(dfd_doc.get("entry_points") or ()),
        *(dfd_doc.get("entrypoints") or ()),
    )
    for ep in entry_points:
        if not isinstance(ep, Mapping):
            continue
        ep_id = ep.get("id") or ep.get("entry_point_id")
        if not isinstance(ep_id, str) or not ep_id:
            continue
        proc_id = ep.get("process") or ep.get("element_id") or ep.get("node_id") or ep.get("component_id")
        explicit_bids = set(_str_items(ep.get("boundary_ids") or ep.get("boundaries") or ep.get("boundary_id")))
        target_bids = explicit_bids or (
            set(element_to_boundaries.get(str(proc_id), ()))
            or _resolve_elem_boundaries(str(proc_id))
            if isinstance(proc_id, str) and proc_id else set()
        )
        entry_point_boundaries[ep_id].update(target_bids)
        if not target_bids:
            derived.gap(f"unassigned_entry_point: {ep_id} has no declared process trust boundary")
        for target_bid in sorted(target_bids):
            b_entry = _ensure_boundary(target_bid)
            _retain(b_entry, "entry_points", "entry_point_id", {
                "entry_point_id": ep_id,
                "name": str(ep.get("enclosing_symbol") or ep.get("name") or ep_id)[:200],
                "kind": str(ep.get("interaction") or ep.get("kind") or "entry_point")[:64],
                "element_id": proc_id if isinstance(proc_id, str) else None,
            })
            _collect_evidence(ep.get("evidence"), b_entry)

    source_id_to_boundaries: dict[str, set[str]] = defaultdict(set)
    for bid, b_entry in boundaries.items():
        for sid in b_entry["source_identities"]:
            source_id_to_boundaries[sid].add(bid)

    for threat in (
        *(tm_doc.get("threats") or ()),
        *(tm_doc.get("stride_threats") or ()),
        *(dfd_doc.get("threats") or ()),
        *(dfd_doc.get("stride_threats") or ()),
    ):
        if not isinstance(threat, Mapping):
            continue
        tid = threat.get("id") or threat.get("threat_id")
        if not isinstance(tid, str) or not tid:
            continue
        t_bids = list(_str_items(threat.get("boundary_ids") or threat.get("boundaries") or threat.get("boundary_id")))
        if not t_bids:
            inferred_t_bids: set[str] = set()
            for fid in _str_items(threat.get("flow_ids") or threat.get("flow_id")):
                inferred_t_bids.update(flow_to_boundaries.get(fid, ()))
            for eid in _str_items(threat.get("element_ids") or threat.get("target_id") or threat.get("element_id")):
                inferred_t_bids.update(_resolve_elem_boundaries(eid))
            for aid in _str_items(threat.get("asset_ids") or threat.get("asset_id")):
                inferred_t_bids.update(asset_to_boundaries.get(aid, ()))
            for pid in _str_items(threat.get("piece_ids") or threat.get("piece_id")):
                inferred_t_bids.update(piece_to_boundaries.get(pid, ()))
            if not inferred_t_bids and isinstance(threat.get("evidence"), (list, tuple)):
                probe = {"source_paths": set(), "evidence_paths": set(), "source_identities": set(),
                         "member_identities": set(), "linked_paths": set(), "evidence_refs": set(),
                         "citations": {}, "projection_gaps": set(), "component_ids": set()}
                _collect_evidence(threat.get("evidence"), probe)
                for sid in probe["source_identities"]:
                    inferred_t_bids.update(source_id_to_boundaries.get(sid, ()))
            t_bids = sorted(inferred_t_bids)
        if not t_bids:
            derived.gap(f"unassigned_threat: {tid} has no declared or source-resolved trust boundary")
            continue
        mit_obj = threat.get("mitigation")
        ext_mits = mitigations_by_threat.get(tid, ())
        mit_state = (
            (mit_obj.get("state") if isinstance(mit_obj, Mapping) else mit_obj if isinstance(mit_obj, str) else None)
            or (ext_mits[0].get("state") if ext_mits and isinstance(ext_mits[0].get("state"), str) else None)
            or threat.get("mitigation_state")
            or threat.get("state")
            or "unassessed"
        )
        t_elem_ids = _str_items(threat.get("element_ids") or threat.get("target_id") or threat.get("element_id"))
        ctrl_ev_refs = [
            ref
            for ca in (threat.get("control_assessments") or ())
            if isinstance(ca, Mapping)
            for ref in _str_items(ca.get("evidence_refs"))
        ]
        related_ctrl_ev = [
            ev
            for rc in (threat.get("related_controls") or ())
            if isinstance(rc, Mapping)
            for ev in (rc.get("evidence") or ())
            if isinstance(ev, (Mapping, str))
        ]
        for bid in t_bids:
            if not isinstance(bid, str) or not bid:
                continue
            b_entry = _ensure_boundary(bid)
            _retain(b_entry, "threats", "threat_id", {
                    "threat_id": tid,
                    "category": str(threat.get("category") or threat.get("stride") or threat.get("stride_category") or "unspecified")[:64],
                    "title": f"{mit_state}: {threat.get('title') or tid}"[:240],
                    "severity": str(threat.get("severity") or "unspecified")[:32],
            })
            for eid in t_elem_ids:
                _attach_element(eid, b_entry, include_member=False)
            _collect_evidence(threat.get("evidence"), b_entry)
            if isinstance(mit_obj, Mapping):
                _collect_evidence(mit_obj.get("evidence"), b_entry)
            for ext_mit in ext_mits:
                _collect_evidence(ext_mit.get("evidence"), b_entry)
            if ctrl_ev_refs:
                _collect_evidence(ctrl_ev_refs, b_entry)
            if related_ctrl_ev:
                _collect_evidence(related_ctrl_ev, b_entry)

    for row in doc_rows:
        payload = row.get("payload") or {}
        fields = payload.get("fields") or {}
        kind, subtype = payload.get("document_kind"), payload.get("subtype")
        loc_path = (row.get("location") or {}).get("path")
        if kind == "dfd" and subtype == "boundary" and isinstance(fields.get("boundary_id"), str):
            bid = fields["boundary_id"]
            b_entry = _ensure_boundary(bid, label=str(fields.get("name") or bid),
                                       trust_level=str(fields.get("trust_level") or "documented_boundary"),
                                       origin="target_document" if not tm_accepted else "generated_and_documented")
            b_entry["doc_identities"].add(row["identity"])
            if isinstance(loc_path, str):
                b_entry["source_paths"].add(loc_path)
                b_entry["evidence_paths"].add(loc_path)
                b_entry["document_paths"].add(loc_path)
        elif kind == "threat_model" and subtype == "threat":
            for bid in fields.get("boundaries") or ():
                if isinstance(bid, str) and bid:
                    b_entry = _ensure_boundary(bid, origin="target_document" if not tm_accepted else "generated_and_documented")
                    b_entry["doc_identities"].add(row["identity"])
                    _retain(b_entry, "threats", "threat_id", {
                            "threat_id": str(fields.get("threat_id") or row["name"])[:120],
                            "category": str(fields.get("category") or "documented")[:64],
                            "title": str(row["name"])[:240],
                            "severity": str(fields.get("severity") or "medium")[:32],
                    })
                    if isinstance(loc_path, str):
                        b_entry["source_paths"].add(loc_path)
                        b_entry["evidence_paths"].add(loc_path)
                        b_entry["document_paths"].add(loc_path)

    upstream = _upstream(selected)
    model_pin = []
    if tm_accepted and isinstance(tm_state.get("handoff_sha256"), str):
        model_pin = [{"name": "threat_model/generated", "shard_id": "dfd-threat-model",
                      "sha256": tm_state["handoff_sha256"]}]
        upstream = [*model_pin, *upstream]
    tm_gaps = list(tm_state.get("gaps") or ())
    ordered_ids = sorted(boundaries)
    for bid in ordered_ids[:context.max_facts]:
        b_entry = boundaries[bid]
        declared_ids = sorted(b_entry["component_ids"])
        declared_set = set(declared_ids)
        member_paths = b_entry["source_paths"] - b_entry["document_paths"]
        owned_files: Counter[str] = Counter()
        shared_files: Counter[str] = Counter()
        unowned = 0
        if context.component_owners is not None:
            for path in member_paths:
                owners, _basis = context.component_owners(path)
                owned_files.update(owners)
                if len(owners) > 1:
                    shared_files.update(owners)
                unowned += not owners
        b_entry["component_ids"].update(owned_files)
        comp_ids = sorted(b_entry["component_ids"])[:_BOUNDARY_MEMBER_LIMIT]
        component_links = [
            {"component_id": cid, "basis": "declared" if cid in declared_set else "member_files",
             "files": owned_files[cid], "shared_files": shared_files[cid]}
            for cid in sorted(comp_ids, key=lambda item: (item not in declared_set, -owned_files[item], item))
        ]
        # At the safety limit the files the boundary's own evidence names are the ones to keep.
        src_paths = sorted(sorted(b_entry["source_paths"], key=lambda path: (path not in b_entry["evidence_paths"], path))
                           [:_BOUNDARY_MEMBER_LIMIT])
        ev_paths = sorted(b_entry["evidence_paths"])[:_BOUNDARY_MEMBER_LIMIT]
        ev_refs = sorted(b_entry["evidence_refs"])[:24]
        doc_ids = sorted(b_entry["doc_identities"])[:_BOUNDARY_MEMBER_LIMIT]
        # Components that only member files name are a list, not an answer: one is the subject only when it is alone.
        subj_id = next((components_by_native[cid] for cid in declared_ids or (comp_ids if len(comp_ids) == 1 else ())
                        if cid in components_by_native), None)
        if subj_id is None:
            subj_id = min(b_entry["source_identities"], default=None)
        if subj_id is None and doc_ids:
            subj_id = doc_ids[0]
        subj_path = next(iter(ev_paths or src_paths), None)
        text_paths = list(dict.fromkeys((*ev_paths, *src_paths)))
        text_omitted = max(0, len(b_entry["source_paths"]) - _BOUNDARY_TEXT_PATHS)
        row_gaps: list[str] = sorted(b_entry["projection_gaps"])
        for gap in row_gaps:
            derived.gap(f"{bid}: {gap}")
        for field, bound in (("element_ids", 32), ("component_ids", _BOUNDARY_MEMBER_LIMIT),
                             ("source_paths", _BOUNDARY_MEMBER_LIMIT), ("evidence_refs", 24),
                             ("doc_identities", _BOUNDARY_MEMBER_LIMIT), ("entry_points", 16),
                             ("cross_boundary_flows", 16), ("threats", 16)):
            total = len(b_entry["seen_details"].get(field, b_entry[field]))
            omitted = max(0, total - bound)
            if omitted:
                gap = f"truncated: {bid}: {omitted} of {total} {field} omitted from boundary detail"
                row_gaps.append(gap)
                derived.gap(gap)
                derived.count(f"omitted_{field}", omitted)
        unlinked = len(member_paths - b_entry["linked_paths"])
        if unlinked and tm_accepted:
            gap = (f"unlinked_source_files: {bid}: {unlinked} of {len(member_paths)} files have no single record in "
                   "the accepted source catalogue for the listed path and digest")
            row_gaps.append(gap)
            derived.gap(gap)
            derived.count("unlinked_boundary_source_files", unlinked)
        if unowned:
            gap = f"unowned_source_files: {bid}: {unowned} of {len(member_paths)} files have no owning component"
            row_gaps.append(gap)
            derived.gap(gap)
            derived.count("unowned_boundary_source_files", unowned)
        if not b_entry["threats"]:
            row_gaps.append("no candidate threats enumerated for this trust boundary")
        if tm_gaps:
            row_gaps.extend(bounded_gaps(tm_gaps, limit=2))
        record_fact = fact(
            context.snapshot, name, context.rule_version,
            {"boundary_id": bid},
            name=f"boundary {bid} {b_entry['name']}"[:256],
            text=(f"threat boundary {bid} {b_entry['name']} {b_entry['trust_level']} "
                  + " ".join(t["category"] for t in b_entry["threats"]) + " "
                  + " ".join(text_paths[:_BOUNDARY_TEXT_PATHS])
                  + (f" (+{text_omitted} more files)" if text_omitted else "")),
            subject_identity=subj_id,
            subject_path=subj_path,
            status="partial" if row_gaps else "complete",
            gaps=row_gaps,
            basis="accepted generated threat hypotheses and catalogued target boundary documents; "
                  "routing context only, not verified vulnerabilities or semantic proof",
            upstream=upstream[:16],
            fact_type="threat_boundary",
            result={
                "schema": BOUNDARY_SCHEMA,
                "boundary_id": bid,
                "name": b_entry["name"],
                "trust_level": b_entry["trust_level"],
                "origin": b_entry["origin"],
                "element_ids": sorted(b_entry["element_ids"])[:32],
                **member_pages("component_ids", comp_ids),
                "component_state": ("none", "one", "several")[min(len(comp_ids), 2)],
                "component_links": component_links[:_BOUNDARY_COMPONENT_LINKS],
                "component_links_omitted": max(0, len(component_links) - _BOUNDARY_COMPONENT_LINKS),
                **member_pages("source_paths", src_paths),
                "source_path_count": len(b_entry["source_paths"]),
                **member_pages("evidence_paths", ev_paths),
                "entry_points": b_entry["entry_points"][:16],
                "cross_boundary_flows": b_entry["cross_boundary_flows"][:16],
                "threats": b_entry["threats"][:16],
                "threat_count": len(b_entry["seen_details"]["threats"]),
                "flow_count": len(b_entry["seen_details"]["cross_boundary_flows"]),
                "entry_point_count": len(b_entry["seen_details"]["entry_points"]),
                "evidence_refs": ev_refs,
                "authority": "routing_context",
            },
        )
        derived.entities.append(record_fact)
        linked_targets: list[str] = []
        for cid in comp_ids:
            if cid in components_by_native:
                linked_targets.append(components_by_native[cid])
        linked_targets.extend(sorted(b_entry["source_identities"]))
        linked_targets.extend(sorted(b_entry["member_identities"]))
        linked_targets.extend(doc_ids)
        linked_targets.extend(sorted(b_entry["citations"]))
        linked_targets = list(dict.fromkeys(linked_targets))
        if len(linked_targets) > _BOUNDARY_LINK_LIMIT:
            gap = f"truncated: {bid}: {len(linked_targets) - _BOUNDARY_LINK_LIMIT} boundary provenance links omitted"
            derived.gap(gap)
            record_fact.payload["gaps"] = bounded_gaps([*record_fact.payload["gaps"], gap])
            record_fact.payload["coverage_status"] = "partial"
            derived.count("omitted_provenance_links", len(linked_targets) - _BOUNDARY_LINK_LIMIT)
        for target_id in linked_targets[:_BOUNDARY_LINK_LIMIT]:
            derived.relations.append(
                RelationRecord(RelationKind.DERIVED_FROM, record_fact.identity.value, target_id,
                               True, 1.0, None, {
                                   "query_set": name, "authority": "routing_context",
                                   "mapping_method": "generated-model-provenance",
                                   "citation": b_entry["citations"].get(target_id),
                               })
            )
    if len(ordered_ids) > context.max_facts:
        derived.gap(f"truncated: {len(ordered_ids) - context.max_facts} trust boundary record(s) exceeded the fact bound")
    derived.count("threat_boundaries", len(derived.entities))
    if tm_accepted and boundaries and context.component_owner_problem:
        derived.gap(f"component ownership: {context.component_owner_problem}; trust boundaries keep only the "
                    "components that the model declares")

    checks: dict[tuple[str, str, int, int], dict[str, Any]] = {}
    unresolved_checks = 0
    for record, id_fields, group in (
        *((flow, ("id", "flow_id"), "flow_ids") for flow in model_flows),
        *((ep, ("id", "entry_point_id"), "entry_point_ids") for ep in entry_points),
    ):
        if not isinstance(record, Mapping) or record.get("interaction") not in _MODEL_CHECK_INTERACTIONS:
            continue
        record_id = next((record[key] for key in id_fields if isinstance(record.get(key), str) and record[key]), None)
        if record_id is None:
            continue
        resolved = False
        for raw_item in record.get("evidence") or ():
            item = ev_by_ref.get(raw_item) if isinstance(raw_item, str) else raw_item
            if not isinstance(item, Mapping):
                continue
            publication = item.get("publication")
            cited = citation_locations.get((str(item.get("entity_id")), str(
                publication.get("sha256") if isinstance(publication, Mapping) else None))) or {}
            span = _locator_span(item.get("locator"))
            path, sha256, first, last = (
                (span.path, span.file_sha256, span.start_line, span.end_line) if span is not None
                else (cited.get("path"), cited.get("file_sha256"), cited.get("start_line"), cited.get("end_line")))
            if not isinstance(path, str) or type(first) is not int or type(last) is not int:
                continue
            try:
                path = _model_path(path)
            except ValueError:
                continue
            if (path, str(sha256)) not in sources_by_location:
                continue
            resolved = True
            if context.source_dispositions.configured and context.source_dispositions.classify(path) != FIRST_PARTY:
                derived.count("excluded_non_first_party_model_checks")
                continue
            check = checks.setdefault((path, str(sha256), first, last), {
                "interactions": set(), "proves": set(), "flow_ids": set(), "entry_point_ids": set(),
                "boundary_ids": set(), "enclosing_symbols": set(), "evidence_refs": set(), "cited": set()})
            check["interactions"].add(record["interaction"])
            check[group].add(record_id)
            if group == "flow_ids":
                check["boundary_ids"].update(flow_to_boundaries.get(record_id, ()))
                if record["interaction"] == "auth_verify":
                    attributes = record.get("attributes")
                    proofs = _str_items(attributes.get("proves")) if isinstance(attributes, Mapping) else ()
                    check["proves"].update(proofs or ("identity",))
            else:
                check["boundary_ids"].update(entry_point_boundaries.get(record_id, ()))
            if isinstance(record.get("enclosing_symbol"), str) and record["enclosing_symbol"]:
                check["enclosing_symbols"].add(record["enclosing_symbol"][:200])
            if isinstance(item.get("ref"), str):
                check["evidence_refs"].add(item["ref"])
            if cited:
                check["cited"].add(item["entity_id"])
        unresolved_checks += not resolved
    if unresolved_checks:
        derived.gap(f"model_check_unresolved: {unresolved_checks} authentication or key-material record(s) of the "
                    "model cite no source location in the accepted catalogue")
    room = max(0, context.max_facts - len(derived.entities))
    for (path, sha256, first, last), check in sorted(checks.items())[:room]:
        source_identity = sources_by_location[(path, sha256)]
        owners, owner_basis = (context.component_owners(path) if context.component_owners is not None
                               else ((), "unknown"))
        site = {"path": path, "file_sha256": sha256, "start_line": first, "end_line": last}
        lists = {key: sorted(check[key]) for key in ("flow_ids", "entry_point_ids", "boundary_ids",
                                                     "enclosing_symbols", "evidence_refs")}
        check_gaps = [f"truncated: {len(values) - _MODEL_CHECK_REFERENCES} of {len(values)} {key} omitted"
                      for key, values in lists.items() if len(values) > _MODEL_CHECK_REFERENCES]
        check_fact = fact(
            context.snapshot, name, context.rule_version, {"kind": "model_check", "site": site},
            name=f"model check {path}:{first}"[:256],
            text=f"model check {' '.join(sorted(check['interactions']))} {path} "
                 + " ".join(lists["enclosing_symbols"][:_MODEL_CHECK_REFERENCES]),
            subject_identity=source_identity, subject_path=path,
            status="partial" if check_gaps else "complete", gaps=check_gaps,
            basis="source location that the accepted generated threat model cites for an authentication or "
                  "key-material step; a place to look, not evidence that the check is right or wrong",
            upstream=upstream[:16], fact_type="model_check",
            result={**site, "interactions": sorted(check["interactions"]), "proves": sorted(check["proves"]),
                    **{key: values[:_MODEL_CHECK_REFERENCES] for key, values in lists.items()},
                    "component_ids": list(owners), "component_basis": owner_basis, "authority": "routing_context"},
        )
        derived.entities.append(check_fact)
        derived.count("model_check")
        for target_id in (source_identity, *sorted(check["cited"])):
            derived.relations.append(RelationRecord(
                RelationKind.DERIVED_FROM, check_fact.identity.value, target_id, True, 1.0, None,
                {"query_set": name, "authority": "routing_context", "mapping_method": "generated-model-provenance"}))
    if len(checks) > room:
        derived.gap(f"truncated: {len(checks) - room} model check record(s) exceeded the fact bound")

    project_behaviors(context, derived, selected, dfd_doc, model_pin, sources_by_location)
    if not tm_accepted and not doc_rows:
        reason = tm_state.get("reason") or "no accepted generated model or catalogued target DFD/threat-model document"
        gap = f"threat boundaries are unavailable: {reason}"
        if not derived.entities:
            return _finish(derived, name, unavailable=gap)
        derived.gap(gap)
    if derived.counts.get("behavior_observation") and not derived.counts.get("modeled_module"):
        derived.gap("behavior membership unavailable: no DFD process module membership was indexed")
    for g in tm_gaps:
        derived.gap(f"threat_model: {g}")
    for gap in _coverage_gaps(shards, (*doc_shards, *shards.select(index="tags", job="job_security_tagging"))):
        derived.gap(gap)
    return _finish(derived, name)


def _select_document_context(shards: ShardSet) -> tuple[Mapping[str, Any], ...]:
    return shards.select(index="documents", job=CATALOG)


def _build_document_context(context: ProductContext, selected: tuple[Mapping[str, Any], ...]) -> Derived:
    """Join accepted declarations and intent by exact route or boundary keys.

    These are navigation facts for a reviewer. A missing test or declaration is a
    coverage question, and a matching test never proves that a control is enforced.
    """
    name = "document_context"
    derived = Derived()
    if not selected:
        return _finish(derived, name, unavailable="no accepted target document shard")
    shards = context.shards
    rows = [row for row in shards.entities(selected, kinds=("document_record",))
            if row.get("payload", {}).get("record_type") == "target_document"]
    def _is_route_param(segment: str) -> bool:
        return bool(
            segment == "{}"
            or (segment.startswith("{") and segment.endswith("}") and len(segment) > 2)
            or (segment.startswith(":") and len(segment) > 1)
            or (segment.startswith("<") and segment.endswith(">") and len(segment) > 2)
        )

    def _parse_route(raw_route: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
        clean = raw_route.split("?", 1)[0].split("#", 1)[0]
        segs = tuple(part for part in clean.split("/") if part)
        norm = tuple("{}" if _is_route_param(part) else part for part in segs)
        return segs, norm

    raw_route_rows: list[tuple[str, str, str, tuple[str, ...], tuple[str, ...], Mapping[str, Any]]] = []
    explicit_prefixes: set[tuple[str, ...]] = set()
    boundaries: dict[str, dict[str, list[Mapping[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    for row in rows:
        payload = row["payload"]
        fields = payload.get("fields") or {}
        kind, subtype = payload.get("document_kind"), payload.get("subtype")
        if subtype in {"operation", "request", "rpc", "field"} and kind in {
            "openapi", "postman", "unit_test", "graphql", "protobuf"
        }:
            method, route = fields.get("method"), fields.get("route")
            if isinstance(method, str) and isinstance(route, str) and route.startswith("/"):
                segs, norm = _parse_route(route)
                raw_route_rows.append((str(kind), method.upper(), route, segs, norm, row))
                if kind == "openapi":
                    for pkey in ("server_prefix", "base_path", "server_base_path"):
                        pval = fields.get(pkey)
                        if isinstance(pval, str) and pval.startswith("/"):
                            psegs, _ = _parse_route(pval)
                            if psegs and not any(_is_route_param(s) for s in psegs):
                                explicit_prefixes.add(psegs)
        elif kind == "dfd" and subtype == "boundary" and isinstance(fields.get("boundary_id"), str):
            boundaries[fields["boundary_id"]]["dfd"].append(row)
        elif kind == "threat_model" and subtype == "threat":
            for boundary in fields.get("boundaries", ()):
                if isinstance(boundary, str):
                    boundaries[boundary]["threat_model"].append(row)

    gateway_tokens = {"api", "rest", "v1", "v2", "v3", "v4"}
    openapi_by_norm: dict[tuple[str, tuple[str, ...]], list[tuple[str, Mapping[str, Any]]]] = defaultdict(list)
    prefix_counts: dict[tuple[str, ...], int] = defaultdict(int)
    openapi_op_count = 0
    for kind, method, route, segs, norm, row in raw_route_rows:
        if kind == "openapi":
            openapi_op_count += 1
            openapi_by_norm[(method, norm)].append((route, row))
            for plen in (1, 2):
                if len(segs) > plen and not any(_is_route_param(s) for s in segs[:plen]):
                    cand_pref = segs[:plen]
                    if all(tok.lower() in gateway_tokens for tok in cand_pref) or plen == 1:
                        prefix_counts[cand_pref] += 1
        elif segs and segs[0].lower() in gateway_tokens:
            for plen in (1, 2):
                if len(segs) > plen and all(tok.lower() in gateway_tokens for tok in segs[:plen]):
                    prefix_counts.setdefault(segs[:plen], 0)

    majority_threshold = max(2, (openapi_op_count + 1) // 2)
    common_prefixes = sorted(
        {
            *explicit_prefixes,
            *(
                pref for pref, count in prefix_counts.items()
                if all(tok.lower() in gateway_tokens for tok in pref)
                or (len(pref) == 1 and count >= majority_threshold)
            ),
        },
        key=lambda pref: (-prefix_counts.get(pref, 0), len(pref), pref),
    )

    canonical_route_for_norm: dict[tuple[str, tuple[str, ...]], str] = {
        key: sorted({r for r, _ in items})[0]
        for key, items in openapi_by_norm.items()
    }
    routes: dict[tuple[str, str], dict[str, list[Mapping[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    for (method, norm), items in openapi_by_norm.items():
        display_route = canonical_route_for_norm[(method, norm)]
        for _, row in items:
            routes[(method, display_route)]["openapi"].append(row)

    def _candidate_norms(segs: tuple[str, ...], norm: tuple[str, ...]) -> list[tuple[int, tuple[str, ...]]]:
        out: list[tuple[int, tuple[str, ...]]] = [(0, norm)]
        for pref in common_prefixes:
            plen = len(pref)
            if segs[:plen] != pref:
                out.append((plen, pref + norm))
            elif len(norm) > plen:
                out.append((0, norm[plen:]))
        return out

    def _match_openapi_key(method: str, segs: tuple[str, ...], norm: tuple[str, ...]) -> tuple[str, str] | None:
        if (method, norm) in canonical_route_for_norm:
            return (method, canonical_route_for_norm[(method, norm)])
        cand_norms = _candidate_norms(segs, norm)
        exact_hits = [
            (method, canonical_route_for_norm[(method, cnorm)])
            for _, cnorm in cand_norms[1:]
            if (method, cnorm) in canonical_route_for_norm
        ]
        unique_exact = list(dict.fromkeys(exact_hits))
        if len(unique_exact) == 1:
            return unique_exact[0]
        scored: dict[tuple[str, str], int] = {}
        for added_plen, cand in cand_norms:
            if ".well-known" in cand:
                continue
            for (omethod, onorm), disp_route in canonical_route_for_norm.items():
                if omethod != method or len(onorm) != len(cand) or "{}" not in onorm:
                    continue
                if all(op == cp for op, cp in zip(onorm, cand) if op != "{}"):
                    non_prefix_literals = sum(1 for op in onorm[added_plen:] if op != "{}")
                    if non_prefix_literals < 1:
                        continue
                    literal_score = sum(1 for op in onorm if op != "{}")
                    scored[(method, disp_route)] = max(scored.get((method, disp_route), -1), literal_score)
        if scored:
            best = max(scored.values())
            winners = [target for target, sc in scored.items() if sc == best]
            if len(winners) == 1 and best >= 1:
                return winners[0]
        return None

    unmatched_routes: dict[tuple[str, tuple[str, ...]], list[tuple[str, str, Mapping[str, Any]]]] = defaultdict(list)
    for kind, method, route, segs, norm, row in raw_route_rows:
        if kind == "openapi":
            continue
        matched = _match_openapi_key(method, segs, norm)
        if matched is not None:
            routes[matched][kind].append(row)
        else:
            unmatched_routes[(method, norm)].append((route, kind, row))

    for (method, _norm), items in unmatched_routes.items():
        display_route = sorted({r for r, _, _ in items})[0]
        for _, kind, row in items:
            routes[(method, display_route)][kind].append(row)

    subjects: list[tuple[str, str, Mapping[str, list[Mapping[str, Any]]]]] = [
        ("route", f"{method} {route}", grouped) for (method, route), grouped in sorted(routes.items())
    ] + [("boundary", boundary, grouped) for boundary, grouped in sorted(boundaries.items())]
    upstream = _upstream(selected)
    for subject_type, key, grouped in subjects[:context.max_facts]:
        members = [row for kind in sorted(grouped) for row in sorted(grouped[kind], key=lambda item: item["identity"])]
        anchor = next((row for row in members if row["payload"].get("document_kind") in {"openapi", "dfd"}),
                      members[0])
        gaps = []
        if subject_type == "route" and not grouped.get("openapi"):
            gaps.append("no accepted OpenAPI declaration for this request")
        if subject_type == "boundary" and not grouped.get("dfd"):
            gaps.append("no accepted DFD boundary for this threat")
        record = fact(context.snapshot, name, context.rule_version,
                      {"subject_type": subject_type, "key": key}, name=f"{subject_type} {key}",
                      text=f"document context {subject_type} {key}",
                      result={"subject_type": subject_type, "key": key,
                              "members": {kind: [row["identity"] for row in grouped[kind]]
                                          for kind in sorted(grouped)},
                              "member_counts": {kind: len(grouped[kind]) for kind in sorted(grouped)},
                              "inference_use": "review context only; verify behavior in source or run evidence"},
                      basis="exact method and route or trust-boundary identifier in accepted target documents",
                      upstream=upstream, subject_identity=anchor["identity"],
                      subject_path=(anchor.get("location") or {}).get("path"),
                      status="partial" if gaps else "complete", gaps=gaps, location=anchor.get("location"),
                      fact_type=f"{subject_type}_context")
        derived.entities.append(record)
        for row in members[:32]:
            derived.relate(RelationKind.DERIVED_FROM, record.identity.value, row["identity"],
                           exact=True, confidence=1.0, method="document-key")
        if len(members) > 32:
            derived.gap(f"{subject_type} {key}: {len(members) - 32} document links exceeded the relation bound")
        for gap in gaps:
            derived.gap(f"{subject_type} {key}: {gap}")
    if len(subjects) > context.max_facts:
        derived.gap(f"truncated: {len(subjects) - context.max_facts} document subject(s) exceeded the fact bound")
    for gap in _coverage_gaps(shards, selected):
        derived.gap(gap)
    return _finish(derived, name)


PRODUCT_RULES: tuple[ProductRule, ...] = (
    ProductRule("build_provenance", "build-provenance/2", _select_build_provenance, _build_build_provenance,
                links=("representation",)),
    ProductRule("artifact_inventory", "artifact-inventory/1", _select_artifact_inventory, _build_artifact_inventory),
    ProductRule("dependency_advisories", "dependency-advisories/5", _select_dependency_advisories,
                _build_dependency_advisories, links=("package_advisory",), feeds=REFERENCE_FEEDS),
    ProductRule("scanner_correlation", "scanner-correlation/3", _select_scanner_correlation,
                _build_scanner_correlation, feeds=("osv",)),
    ProductRule("ci_trust", "ci-trust/1", _select_ci_trust, _build_ci_trust),
    ProductRule("history_context", "history-context/2", _select_history_context, _build_history_context,
                links=("history_code",)),
    ProductRule("control_evidence", "control-evidence/10", _select_control_evidence, _build_control_evidence,
                owasp=True),
    ProductRule("reference_intelligence", "reference-intelligence/3", _select_reference,
                _build_reference_intelligence, feeds=("mitre",)),
    ProductRule("symbol_links", "symbol-links/1", _select_symbol_links, _build_symbol_links,
                links=("symbol_syntax",)),
    ProductRule("document_context", "document-context/2", _select_document_context, _build_document_context),
    ProductRule("threat_boundaries", "threat-boundaries/7", _select_threat_boundaries, _build_threat_boundaries,
                threat_model=True),
)
assert tuple(rule.query_set for rule in PRODUCT_RULES) == FIRST_STAGE_SETS
# Stage-1 sets are live query sets; no retired graph set may come back as a product.
assert set(FIRST_STAGE_SETS) <= set(QUERY_SETS) and not set(FIRST_STAGE_SETS) & set(RETIRED_GRAPH_SETS)


def product_rule(query_set: str) -> ProductRule:
    return next(rule for rule in PRODUCT_RULES if rule.query_set == query_set)
