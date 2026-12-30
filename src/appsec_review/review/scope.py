"""Accepted-manifest scope assembly for the inference security review (contract gates 1-2).

``accept_manifest`` resolves the run's accepted index pointer, verifies the producer handoff, the
manifest, every physical shard and each shard's embedded identity through the retrieval verifiers,
and returns an immutable :class:`AcceptedScope`. Any mismatch is an :class:`IntegrityError`; it is
never converted into a gap. The scope's evidence map names available and missing coverage per
producer, components, build units and reference-intelligence freshness. An unavailable producer
is a coverage gap, never evidence that a target is clean.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any

from appsec_review.indexing.store import ShardSet, shard_key, shard_summary
from appsec_review.jobs.component_roots import Component, owners_or_folder, root_of, under
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.retrieval.core import RetrievalGap, resolve_accepted_manifest
from appsec_review.retrieval.index import IndexSelection, load_verified_manifest
from appsec_review.review.dispositions import DISPOSITIONS, DISPOSITION_RULE, FIRST_PARTY, SourceDispositions
from appsec_review.review.identity import make_id
from appsec_review.review.models import Gap, GapClass, IntegrityError
from appsec_review.storage import file_sha256


SCOPE_RULE = "appsec-review/review-scope/1"
GAP_STATES = ("missing", "skipped", "failed", "unavailable", "partial", "stale", "ambiguous", "truncated")
# Dependency scanner observation shards: the evidence-collection package scanners and dependency
# intelligence's NVD CPE range lookup of corroborated native releases (``native-advisory``), and the
# bundled libraries with their reachability (``library-reachability``).
DEPENDENCY_SHARDS = frozenset({"osv_scanner", "grype", "native-advisory", "library-reachability"})
# Other owners of a shared file named in a unit's context: common code can belong to tens of projects.
MAX_SHARED_OWNERS = 8
REFERENCE_QUERY_SETS = ("dependency_advisories", "reference_intelligence")


@dataclass(frozen=True, slots=True)
class ScopeGap:
    """One named coverage gap in the contract's package gap shape."""

    producer: str
    scope: str
    state: str
    reason: str

    def __post_init__(self) -> None:
        if self.state not in GAP_STATES:
            raise ValueError(f"invalid gap state: {self.state}")
        if not self.producer or not self.scope or not self.reason:
            raise ValueError("a gap names its producer, scope and reason")

    @property
    def gap_id(self) -> str:
        return make_id("gap", 1, {"producer": self.producer, "scope": self.scope, "state": self.state,
                                  "reason": self.reason})

    def record(self) -> dict[str, str]:
        return {"gap_id": self.gap_id, "producer": self.producer, "scope": self.scope, "state": self.state,
                "reason": self.reason[:1000]}

    def to_gap(self) -> Gap:
        return Gap(self.gap_id, GapClass.COVERAGE_GAP, f"{self.producer}:{self.scope}", self.reason[:1000])


def sorted_gaps(gaps: Iterable[ScopeGap]) -> tuple[ScopeGap, ...]:
    unique = {gap.gap_id: gap for gap in gaps}
    return tuple(unique[key] for key in sorted(unique))


def _job(shard: Mapping[str, Any]) -> str | None:
    return (shard.get("producer") or {}).get("job")


def _sid(shard: Mapping[str, Any]) -> str:
    return str(shard.get("shard_id", "default"))


def _query_set(shard: Mapping[str, Any]) -> str | None:
    return (shard.get("producer") or {}).get("query_set")


def _is_codeql(shard: Mapping[str, Any]) -> bool:
    return shard["name"] == "observations" and (_job(shard) == "job_codeql_analysis" or _sid(shard).startswith("codeql"))


def _is_ci(shard: Mapping[str, Any]) -> bool:
    return shard["name"] == "observations" and (_job(shard) == "job_ci_configuration_analysis"
                                                 or _sid(shard).startswith("ci_"))


def _is_artifact(shard: Mapping[str, Any]) -> bool:
    return shard["name"] == "observations" and (_job(shard) == "job_artifact_security_analysis"
                                                 or _sid(shard) == "artifact-security")


def _is_dependency(shard: Mapping[str, Any]) -> bool:
    return shard["name"] == "observations" and _sid(shard) in DEPENDENCY_SHARDS


def _tool(shard: Mapping[str, Any]) -> str | None:
    return (shard.get("producer") or {}).get("producer")


# job_evidence_collection runs one tool per shard (``producer.producer`` is the tool id). Tools whose
# observations belong to a lead family other than source SAST, or are deliberately not leads (SBOM
# inventory, binary hardening, workflow findings the CI job reviews itself), never count as source-SAST
# coverage.
SECRET_TOOLS = frozenset({"tool-gitleaks"})
CONFIG_TOOLS = frozenset({"tool-hadolint", "tool-checkov", "tool-trivy"})
NON_SAST_EVIDENCE_TOOLS = frozenset({*SECRET_TOOLS, *CONFIG_TOOLS, "tool-zizmor", "tool-syft", "tool-blint"})


def _evidence_tool_in(tools: frozenset[str]) -> Callable[[Mapping[str, Any]], bool]:
    return lambda shard: (shard["name"] == "observations" and _job(shard) == "job_evidence_collection"
                          and _tool(shard) in tools)


def _is_source_sast(shard: Mapping[str, Any]) -> bool:
    if shard["name"] != "observations":
        return False
    if _job(shard) in {"job_clang_static_analysis", "job_threat_model_generation"}:
        return True
    if _job(shard) == "job_cpp_compiled_analysis":          # Infer; the other branches publish no observations
        return (shard.get("producer") or {}).get("branch") == "infer"
    return (_job(shard) == "job_evidence_collection" and _tool(shard) not in NON_SAST_EVIDENCE_TOOLS and
            not (_is_dependency(shard) or _is_codeql(shard) or _is_ci(shard) or _is_artifact(shard)))


def _precomputed(query_set: str) -> Callable[[Mapping[str, Any]], bool]:
    return lambda shard: shard["name"] == "precomputed" and _query_set(shard) == query_set


def _index(name: str, job: str | None = None) -> Callable[[Mapping[str, Any]], bool]:
    return lambda shard: shard["name"] == name and (job is None or _job(shard) in (job, None))


# Producer name -> accepted-shard selector. Lead families and review units name these producers.
PRODUCERS: Mapping[str, Callable[[Mapping[str, Any]], bool]] = {
    "catalog_source": _index("source"),
    "catalog_components": _index("components"),
    "catalog_build": _index("build", "job_target_catalog"),
    "source_sast": _is_source_sast,
    "secret_scanner": _evidence_tool_in(SECRET_TOOLS),
    "config_scanner": _evidence_tool_in(CONFIG_TOOLS),
    "codeql": _is_codeql,
    "artifact_scanner": _is_artifact,
    "dependency_scanner": _is_dependency,
    "ci_configuration": _is_ci,
    "post_build_hardening": _index("build_security"),
    "review_prioritization": _index("priority"),
    "source_history": _index("history"),
    "security_tagging": _index("tags"),
    "test_coverage": _index("analysis", "job_test_coverage"),
    "profile_data": _index("analysis", "job_profile_data"),
    "dependency_intelligence": _index("inventory", "job_dependency_intelligence"),
    "scanner_correlation": _precomputed("scanner_correlation"),
    "dependency_advisories": _precomputed("dependency_advisories"),
    "reference_intelligence": _precomputed("reference_intelligence"),
    "control_evidence": _precomputed("control_evidence"),
    # Code-graph facts (docs/architecture/code-graph-precomputation.md 7.4): one ``graph`` shard per
    # (CodeQL scope, family); every non-complete (scope, family) coverage row is a named gap here.
    "code_graph": _index("graph", "job_code_graph_index"),
}


@dataclass(frozen=True, slots=True)
class ProducerCoverage:
    producer: str
    state: str                                  # available | partial | stale | missing
    shards: tuple[Mapping[str, Any], ...]
    gaps: tuple[ScopeGap, ...]

    def record(self) -> dict[str, Any]:
        return {"producer": self.producer, "state": self.state,
                "shards": ShardSet.identities(self.shards), "gap_ids": [gap.gap_id for gap in self.gaps]}


@dataclass(frozen=True, slots=True)
class BuildUnit:
    build_unit_id: str
    root: str
    identity: str
    languages: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class SourceFile:
    path: str
    identity: str
    language: str | None
    # Source disposition (review/dispositions.py): first_party unless a configured glob names it otherwise.
    disposition: str = FIRST_PARTY


def _by_root(items: Iterable[Any]) -> dict[str, Any]:
    """The item of each root, by identity the first if several share one."""
    found: dict[str, Any] = {}
    for item in items:
        if item.root not in found or item.identity < found[item.root].identity:
            found[item.root] = item
    return found


def _by_path(sources: Iterable[SourceFile]) -> dict[str, SourceFile]:
    """The first entry of each path."""
    found: dict[str, SourceFile] = {}
    for item in sources:
        found.setdefault(item.path, item)
    return found


def _roots_of(path: str) -> Iterator[str]:
    """Every root that ``under`` accepts for the path, the longest first."""
    yield path
    end = path.rfind("/")
    while end >= 0:
        if path[:end] != ".":
            yield path[:end]
        end = path.rfind("/", 0, end)
    if path != ".":
        yield "."


def _longest(path: str | None, by_root: Mapping[str, Any]) -> Any | None:
    """What ``component_roots.longest_root`` finds, without going through all items for each path."""
    return None if path is None else next((by_root[root] for root in _roots_of(path) if root in by_root), None)

@dataclass(frozen=True, slots=True)
class AcceptedScope:
    """The verified accepted inputs of one review run and their evidence map."""

    run_id: str
    run_root: Path
    manifest_path: Path
    manifest_sha256: str
    target_snapshot: str
    shards: tuple[Mapping[str, Any], ...]
    components: tuple[Component, ...]
    build_units: tuple[BuildUnit, ...]
    source_files: tuple[SourceFile, ...]
    producers: tuple[ProducerCoverage, ...]
    freshness: Mapping[str, str]
    gaps: tuple[ScopeGap, ...]
    _sha: Mapping[tuple[str, str], str] = field(default_factory=dict, repr=False)
    # The configured source dispositions the scope was accepted under; paths outside the catalog are
    # classified by the same globs, so a lead located anywhere gets exactly one disposition.
    dispositions: SourceDispositions = field(default_factory=SourceDispositions)
    selection: IndexSelection | None = None
    excluded_shards: tuple[Mapping[str, Any], ...] = ()
    _manifest: Mapping[str, Any] | None = field(default=None, repr=False)
    # Accepted component owners of a path, most exposed first, as security tagging decided them with the
    # project source lists. ``None``: the review has no such decision and the folder alone names the owner.
    file_owners: Callable[[str], tuple[Component, ...]] | None = field(default=None, repr=False, compare=False)
    # Lookups by path, built on first use: a review asks for the place of every lead and file many times.
    _places: dict[str, Mapping[str, Any]] = field(default_factory=dict, init=False, repr=False, compare=False)

    @property
    def view_identity(self) -> str:
        return (self.selection.view_identity(self.manifest_sha256)
                if self.selection is not None else self.manifest_sha256)

    @property
    def store(self) -> ShardSet:
        if self.selection is None:
            return ShardSet(self.run_root, self.shards)
        return ShardSet(self.run_root, self.shards, selection=self.selection, manifest=self._manifest)

    def producer(self, name: str) -> ProducerCoverage:
        for item in self.producers:
            if item.producer == name:
                return item
        raise KeyError(name)

    def shard_sha256(self, shard: Mapping[str, Any]) -> str:
        return self._sha[shard_key(shard)]

    def select(self, predicate: Callable[[Mapping[str, Any]], bool]) -> tuple[Mapping[str, Any], ...]:
        return tuple(shard for shard in self.shards if predicate(shard))

    def _place(self, name: str, build: Callable[[], Mapping[str, Any]]) -> Mapping[str, Any]:
        found = self._places.get(name)
        if found is None:
            found = self._places[name] = build()
        return found

    def folder_component_for(self, path: str | None) -> Component | None:
        return _longest(path, self._place("components", lambda: _by_root(self.components)))

    def components_for(self, path: str | None) -> tuple[Component, ...]:
        """Every component that owns ``path``, most exposed first; the folder's component when nothing else does."""
        folder = self.folder_component_for(path)
        return owners_or_folder(path, () if folder is None else (folder,), self.file_owners)
    def component_for(self, path: str | None) -> Component | None:
        """The one component a unit or package for ``path`` is filed under: the first of ``components_for``."""
        return next(iter(self.components_for(path)), None)

    def owns(self, component_id: str, path: str | None) -> bool:
        """Whether a producer may name ``component_id`` for ``path``: one of its owners or its folder's component."""
        folder = self.folder_component_for(path)
        return (folder is not None and folder.component_id == component_id) or any(
            item.component_id == component_id for item in self.components_for(path))

    def review_components(self, component_id: str, path: str | None) -> tuple[str, ...]:
        """Component ids to file evidence of ``component_id`` on ``path`` under.

        A file of several components is reviewed once, under the first owner, so evidence that another owner
        holds on it is filed there too.
        """
        owners = [item.component_id for item in self.components_for(path)]
        return tuple(dict.fromkeys((component_id, owners[0]))) if component_id in owners else (component_id,)

    def shared_owners(self, component_id: str, paths: Iterable[str]) -> tuple[Component, ...]:
        """The other owners of ``paths``, most exposed first and bounded, for the reviewer's context."""
        ranks: dict[Component, int] = {}
        for path in paths:
            for rank, item in enumerate(self.components_for(path)):
                if item.component_id != component_id:
                    ranks[item] = min(rank, ranks.get(item, rank))
        return tuple(sorted(ranks, key=lambda item: (ranks[item], item.component_id, item.identity)))[
            :MAX_SHARED_OWNERS]

    def build_unit_for(self, path: str | None) -> BuildUnit | None:
        return _longest(path, _by_root(self.build_units))

    def build_unit_ids_for(self, path: str | None) -> frozenset[str]:
        """Every build unit whose root contains the path; two build units can share one root (``.``)."""
        return frozenset() if path is None else frozenset(
            item.build_unit_id for item in self.build_units if under(path, item.root))

    def source_for(self, path: str | None) -> SourceFile | None:
        return self._place("sources", lambda: _by_path(self.source_files)).get(path)

    def disposition_for(self, path: str | None) -> str:
        """Disposition of a target-relative path: the catalog's source file, else the configured globs."""
        source = self.source_for(path)
        return source.disposition if source is not None else self.dispositions.classify(path)

    def disposition_counts(self) -> dict[str, int]:
        """Accepted source files per disposition; every disposition is listed, zero included."""
        counts = {name: 0 for name in DISPOSITIONS}
        for item in self.source_files:
            counts[item.disposition] = counts.get(item.disposition, 0) + 1
        return counts

    @property
    def index_names(self) -> tuple[str, ...]:
        return tuple(sorted({str(shard["name"]) for shard in self.shards}))

    @property
    def query_sets(self) -> tuple[str, ...]:
        found = {
            str(_query_set(shard))
            for shard in self.shards
            if shard["name"] == "precomputed" and _query_set(shard)
        }
        if "control_evidence" not in found:
            try:
                if self.producer("control_evidence").state != "missing":
                    found.add("control_evidence")
            except KeyError:
                pass
        return tuple(sorted(found))

    def control_evidence_rows(self) -> tuple[tuple[dict[str, Any], str, str, str], ...]:
        """Return ``(row, shard_name, shard_id, shard_sha256)`` from indexed ``control_evidence`` or accepted OWASP."""
        cov = self.producer("control_evidence")
        if cov.shards:
            out: list[tuple[dict[str, Any], str, str, str]] = []
            for shard in cov.shards:
                s_name = str(shard["name"])
                s_id = str(shard.get("shard_id", "default"))
                s_sha = self.shard_sha256(shard)
                for row in self.store.entities((shard,), kinds=("precomputed_fact",)):
                    out.append((dict(row), s_name, s_id, s_sha))
            return tuple(out)
        if cov.state == "missing":
            return ()
        from appsec_review.indexing import products
        from appsec_review.indexing.inventory import accepted_owasp_publication
        from appsec_review.indexing.store import accepted_handoff

        publication = accepted_owasp_publication(
            self.run_root,
            accepted_handoff(self.run_root, "job_owasp_control_assessment"),
        )
        if publication.get("status") != "accepted":
            return ()
        rule = products.product_rule("control_evidence")
        context = products.ProductContext(
            self.run_root,
            self.target_snapshot,
            self.store,
            {},
            {},
            publication,
            200_000,
            rule.version,
        )
        derived = rule.build(context, rule.select(self.store))
        manifest_sha = str(publication["manifest_sha256"])
        return tuple(
            (
                {
                    "identity": ent.identity.value,
                    "kind": ent.identity.kind.value,
                    "native_id": ent.native_id,
                    "name": ent.name,
                    "text": ent.text,
                    "payload": dict(ent.payload),
                },
                "owasp",
                "qs-control_evidence",
                manifest_sha,
            )
            for ent in derived.entities
        )

    def verify(self) -> None:
        """Re-verify every accepted shard; uses the immutable snapshot copy when active."""
        from appsec_review.storage.validation import validation_scope, verified_digest

        if self.selection is not None:
            load_verified_manifest(self.run_root, self.manifest_path, self.manifest_sha256,
                                   selection=self.selection)
            return
        with validation_scope(self.run_root):
            for shard in self.shards:
                path = (self.run_root / str(shard["relative_path"])).resolve()
                if self.run_root not in path.parents or not path.is_file():
                    raise IntegrityError(f"accepted shard changed during assembly: {shard['name']}/{_sid(shard)}")
                try:
                    verified_digest(self.run_root, path, str(shard["sha256"]))
                except ValueError as exc:
                    raise IntegrityError(f"accepted shard changed during assembly: {shard['name']}/{_sid(shard)}") from exc
            try:
                verified_digest(self.run_root, self.manifest_path, self.manifest_sha256)
            except ValueError as exc:
                raise IntegrityError("accepted manifest changed during assembly") from exc

    def evidence_map(self) -> dict[str, Any]:
        """Deterministic map of available and missing coverage; never a clean verdict."""
        languages: dict[str, int] = {}
        for item in self.source_files:
            languages[item.language or "unknown"] = languages.get(item.language or "unknown", 0) + 1
        ordered_producers = sorted(self.producers, key=lambda item: item.producer)
        ordered_components = sorted(self.components, key=lambda item: (item.component_id, item.identity))
        ordered_units = sorted(self.build_units, key=lambda item: (item.build_unit_id, item.identity))
        return {
            "schema": "appsec-review/review-evidence-map/1", "rule": SCOPE_RULE, "run_id": self.run_id,
            "manifest_sha256": self.manifest_sha256, "target_snapshot": self.target_snapshot,
            **({"view_identity": self.view_identity,
                "excluded_shards": [{"name": item["name"], "shard_id": _sid(item),
                                     "producer": _job(item), "disposition": "not_selected"}
                                    for item in self.excluded_shards]} if self.selection is not None else {}),
            "producers": [item.record() for item in ordered_producers],
            "available": sorted(item.producer for item in ordered_producers if item.state != "missing"),
            "missing": sorted(item.producer for item in ordered_producers if item.state == "missing"),
            "components": [{"component_id": item.component_id, "root": item.root, "identity": item.identity,
                            "trust_boundary_id": None} for item in ordered_components],
            "build_units": [{"build_unit_id": item.build_unit_id, "root": item.root, "identity": item.identity,
                             "languages": list(item.languages)} for item in ordered_units],
            "languages": dict(sorted(languages.items())),
            "source_dispositions": {"rule": DISPOSITION_RULE, "files": self.disposition_counts(),
                                    "patterns": self.dispositions.record()},
            "reference_freshness": dict(sorted(self.freshness.items())),
            "indexes": list(self.index_names), "query_sets": list(self.query_sets),
            "gaps": [gap.record() for gap in sorted_gaps(self.gaps)],
        }


def _verified(run_root: Path, manifest_path: Path | None = None,
              manifest_sha256: str | None = None, *,
              selection: IndexSelection | None = None) -> tuple[Path, str, Mapping[str, Any]]:
    if selection is not None and (manifest_path is None or manifest_sha256 is None):
        raise IntegrityError("selected source views require an explicit manifest path and pin")
    try:
        if manifest_path is None or manifest_sha256 is None:
            manifest_path, accepted_sha = resolve_accepted_manifest(run_root)
        else:
            manifest_path = (Path(manifest_path).absolute() if selection is not None
                             else Path(manifest_path).resolve())
            accepted_sha = manifest_sha256
        manifest, actual = load_verified_manifest(run_root, manifest_path, accepted_sha, selection=selection)
    except (RetrievalGap, ValueError, OSError, json.JSONDecodeError, TypeError) as exc:
        raise_machine_fault(exc)    # an IntegrityError would forbid the second try
        raise IntegrityError(f"accepted index set failed verification: {exc}") from exc
    if actual != accepted_sha:
        raise IntegrityError("accepted manifest hash does not match the accepted pointer")
    if manifest.get("run_id") != run_root.name:
        raise IntegrityError("accepted manifest run isolation mismatch")
    return manifest_path, actual, manifest


def _check_embedded(run_root: Path, shards: Iterable[Mapping[str, Any]], snapshot: str, *,
                    selection: IndexSelection | None = None, manifest: Mapping[str, Any] | None = None) -> None:
    for shard in shards:
        try:
            summary = (shard_summary(run_root, shard) if selection is None else
                       shard_summary(run_root, shard, selection=selection, manifest=manifest))
        except Exception as exc:  # unreadable shard content is an integrity failure
            raise IntegrityError(f"accepted shard is unreadable: {shard['name']}/{_sid(shard)}") from exc
        if not summary["counts_agree"]:
            raise IntegrityError(f"accepted shard row counts contradict its metadata: {shard['name']}/{_sid(shard)}")
        if summary["target_snapshot"] != snapshot:
            raise IntegrityError(f"accepted shard snapshot mismatch: {shard['name']}/{_sid(shard)}")


def _coverage(store: ShardSet, name: str, shards: tuple[Mapping[str, Any], ...]) -> ProducerCoverage:
    if not shards:
        gap = ScopeGap(name, "run", "missing", f"no accepted {name} shard in the accepted index set; "
                                               "its coverage is unknown, not clean")
        return ProducerCoverage(name, "missing", (), (gap,))
    gaps: list[ScopeGap] = []
    stale = False
    for row in store.coverage(shards):
        if row["status"] == "complete":
            continue
        stale = stale or row["status"] == "stale"
        state = {"stale": "stale", "unavailable": "unavailable"}.get(row["status"], "partial")
        gaps.append(ScopeGap(name, f"{row['index']}/{row['shard_id']}:{row['area']}", state,
                             str(row["gap"] or f"coverage {row['status']} without a published reason")))
    published = {gap.reason for gap in gaps}
    for shard in shards:
        for text in shard.get("gaps", ()):
            if str(text) in published:
                continue
            stale = stale or str(text).startswith("stale")
            gaps.append(ScopeGap(name, f"{shard['name']}/{_sid(shard)}", "stale" if str(text).startswith("stale")
                                 else "partial", str(text)))
    ordered = sorted_gaps(gaps)
    return ProducerCoverage(name, "stale" if stale else "partial" if ordered else "available", shards, ordered)


def accept_manifest(run_root: Path, *, manifest_path: Path | None = None,
                    manifest_sha256: str | None = None,
                    dispositions: SourceDispositions | None = None,
                    selection: IndexSelection | None = None) -> AcceptedScope:
    """Verify the run's accepted index set and build its evidence map (gates 1 and 2).

    ``dispositions`` (``settings.source_dispositions``) classifies every accepted source file; without it
    every file is first-party, the library default.
    """
    policy = dispositions if dispositions is not None else SourceDispositions()
    run_root = Path(run_root).resolve()
    manifest_path, manifest_sha, manifest = _verified(run_root, manifest_path, manifest_sha256, selection=selection)
    snapshot = str(manifest.get("target_snapshot", ""))
    shards = tuple(sorted((dict(item) for item in manifest.get("indexes", ())), key=shard_key))
    excluded = tuple(item for item in shards if selection is not None and not selection.includes(item))
    if selection is not None:
        shards = tuple(item for item in shards if selection.includes(item))
    if selection is None:
        _check_embedded(run_root, shards, snapshot)
        store = ShardSet(run_root, shards)
    else:
        # The shared selected-payload verifier already checked counts and target identity.
        store = ShardSet(run_root, shards, selection=selection, manifest=manifest)
    producers_list = [_coverage(store, name, tuple(shard for shard in shards if select(shard)))
                      for name, select in sorted(PRODUCERS.items())]
    by_name = {item.producer: item for item in producers_list}
    if selection is None and not by_name["control_evidence"].shards:
        from appsec_review.indexing.inventory import accepted_owasp_publication
        from appsec_review.indexing.store import accepted_handoff

        try:
            owasp_pub = accepted_owasp_publication(
                run_root,
                accepted_handoff(run_root, "job_owasp_control_assessment"),
            )
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise IntegrityError(f"accepted OWASP publication failed verification: {exc}") from exc
        if owasp_pub.get("status") == "accepted":
            pub_gaps: list[ScopeGap] = []
            for member in owasp_pub.get("shards", ()):
                if isinstance(member, Mapping):
                    fam = str(member.get("family") or "owasp")
                    sid = str(member.get("shard_id") or "default")
                    for gap_txt in member.get("gaps", ()) or ():
                        pub_gaps.append(ScopeGap("control_evidence", f"owasp/{fam}/{sid}", "partial", str(gap_txt)))
            ordered_pub_gaps = sorted_gaps(pub_gaps)
            by_name["control_evidence"] = ProducerCoverage(
                "control_evidence",
                "partial" if ordered_pub_gaps else "available",
                (),
                ordered_pub_gaps,
            )
            producers_list = [by_name[item.producer] for item in producers_list]
    producers = tuple(producers_list)

    components = sorted({Component(str(row["native_id"]), root_of(row["payload"].get("root")), row["identity"])
                         for row in store.entities(by_name["catalog_components"].shards, kinds=("component",))},
                        key=lambda item: (item.component_id, item.identity))
    units: dict[str, BuildUnit] = {}
    for row in store.entities(by_name["catalog_build"].shards, kinds=("build_action",)):
        unit_id = row["payload"].get("build_unit_id")
        if not isinstance(unit_id, str) or not unit_id:
            continue
        languages = row["payload"].get("languages") or ()
        candidate = BuildUnit(unit_id, root_of(row["payload"].get("root")), row["identity"],
                              tuple(sorted(str(item) for item in languages)))
        if unit_id in units and units[unit_id] != candidate:
            raise IntegrityError(f"accepted build catalog declares build unit {unit_id} twice")
        units[unit_id] = candidate
    sources: dict[str, SourceFile] = {}
    for row in store.entities(by_name["catalog_source"].shards, kinds=("source_file",)):
        path = (row["location"] or {}).get("path") or row["payload"].get("path") or row["native_id"]
        language = row["payload"].get("language")
        sources.setdefault(str(path), SourceFile(str(path), row["identity"],
                                                 str(language) if language else None, policy.classify(str(path))))

    freshness = {name: by_name[name].state for name in REFERENCE_QUERY_SETS}
    gaps: list[ScopeGap] = [gap for item in producers for gap in item.gaps]
    if not components:
        gaps.append(ScopeGap("catalog_components", "run", "unavailable",
                             "no accepted component entity; hunts are scoped to the unassigned component"))
    if not units:
        gaps.append(ScopeGap("catalog_build", "run", "unavailable",
                             "no accepted build unit; hunts are not partitioned by build unit"))
    return AcceptedScope(
        run_id=run_root.name, run_root=run_root, manifest_path=manifest_path, manifest_sha256=manifest_sha,
        target_snapshot=snapshot, shards=shards, components=tuple(components),
        build_units=tuple(units[key] for key in sorted(units)),
        source_files=tuple(sources[key] for key in sorted(sources)), producers=producers,
        selection=selection, excluded_shards=excluded,
        _manifest=manifest if selection is not None else None,
        freshness=freshness, gaps=sorted_gaps(gaps),
        _sha={shard_key(shard): str(shard["sha256"]) for shard in shards}, dispositions=policy)
