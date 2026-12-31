"""Build a small accepted index set for inference-review tests.

The run holds two languages (Python, C) in two components and two build units; source-SAST
leads that are High, Critical, unknown-severity, suppressed, duplicate, unlocated, medium and low;
one CodeQL lead; two dependency advisories; two CI rule findings; review-prioritization, history,
hotspot and tag signals; an accepted ``scanner_correlation`` shard built by ``indexing/sast.py``;
and ``dependency_advisories`` and ``reference_intelligence`` shards built by the real
``indexing/products.py`` rules over pinned fixture reference feeds (OSV, NVD, KEV, EPSS, MITRE)
published offline through the real sync code (``tests/fixtures/reference_feeds.py``). By default
the OSV feed is stale; ``dep_high`` (GHSA-aaaa-bbbb-cccc, alias CVE-2026-0001) is enriched with NVD
CVSS v3.1 and v4.0, a KEV listing and EPSS; ``dep_low`` (GHSA-dddd-eeee-ffff, alias CVE-2026-0002)
resolves to a Rejected NVD record with no CVSS. Artifact-scanner, post-build hardening and OWASP
control producers are absent, so their lead families must surface as coverage gaps.

Usage::

    from tests.fixtures.inference_review.builder import build_accepted_index_set
    fixture = build_accepted_index_set(tmp_path)              # FixtureRun
    scope = accept_manifest(fixture.run_root)
    fixture.ids["sast_critical"]                              # logical identity of a named lead

``omit`` drops named shards (see ``SHARDS``) before the manifest is written; ``seed`` shuffles
entity insertion order, which must not change any shard or package byte. ``omit_feeds`` leaves a
reference feed unpublished (unavailable) and ``stale_feeds`` pins a feed older than its freshness
bound; ``kev_cves``, ``nvd_records`` and ``mitre_weaknesses`` replace the fixture feed contents.

``third_party`` adds two vendored C files (``third_party/zlib/inflate.c`` at the target root and
``native/third_party/lz4/lz4.c`` inside the native component) with a high-severity Semgrep and a high-severity
cppcheck observation located in them, a cppcheck ``style`` observation in each tree, and a cppcheck ``warning``
in first-party ``native/src/parse.c`` (T-165 dispositions, T-167 stylistic classes).

``config`` binds the run to that configuration file (loaded under the ambient environment, so set any
capacity overlay first) before the synthetic upstream handoff is frozen. A test that later drives the
real runner over the run must pass the configuration it will run with: the runner refuses a run bound
to another resolved configuration, and an accepted handoff must match the run's frozen configuration.
"""
from __future__ import annotations

import hashlib

from dataclasses import asdict, dataclass, field
import json
import random
from pathlib import Path
from typing import Any, Iterable, Mapping

from appsec_review.indexing import products
from appsec_review.indexing.derive import publish_derived
from appsec_review.indexing.store import ShardSet
from appsec_review.indexing.products_base import AcceptedShards, to_derived
from appsec_review.indexing.sast import build_scanner_correlation
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind, RelationRecord,
    SourceLocation, index_fingerprint, write_manifest,
)
from appsec_review.retrieval.precomputed import FACT_SCHEMA
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.artifacts import ARTIFACTS_BY_JOB, Artifact
from appsec_review.runtime.artifacts import (
    GapStreamWriter,
    flip_current_symlink,
    write_instance_status,
    write_run_metadata,
)
from appsec_review.runtime.registry import builtin_registry
from appsec_review.storage import atomic_bytes, atomic_json, file_sha256
from tests.fixtures import reference_feeds as feeds


RUN_ID = "2026-10-12-0001"
SNAPSHOT = "target-sha256:" + "7" * 64
SHARDS = ("source", "components", "build", "semgrep", "opengrep", "codeql", "osv", "ci", "priority", "history",
          "tags", "scanner_correlation", "dependency_advisories", "reference_intelligence", "gitleaks", "cppcheck",
          "facets")
# The seeded credential of the opt-in ``secrets`` fixture: no artifact the intake produces may contain it.
FIXTURE_SECRET = "sk_live_9f8e7d6c5b4a39281706f5e4d3c2b1a0"
SECRET_FILE = "native/src/config.cpp"
SECRET_SOURCE = ("#include <string>\n"
                 f'static const char *kApiKey = "{FIXTURE_SECRET}";\n'
                 "int send_key() { return post(kApiKey); }\n")
FEEDS = ("osv", "nvd", "kev", "epss", "mitre")
FEED_OVERRIDES = {"kev": 7, "epss": 3}
V31 = {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "baseScore": 7.5,
       "baseSeverity": "HIGH"}
V40 = {"version": "4.0", "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N",
       "baseScore": 8.7, "baseSeverity": "HIGH"}
NVD_RECORDS = (
    feeds.nvd_vulnerability("CVE-2026-0001", cwes=["CWE-400"], description="requests unbounded resource consumption",
                            metrics={"cvssMetricV31": [V31], "cvssMetricV40": [V40]}),
    feeds.nvd_vulnerability("CVE-2026-0002", status="Rejected", description="** REJECT ** duplicate"),
)
KEV_CVES = ("CVE-2026-0001",)
EPSS_ROWS = (("CVE-2026-0001", 0.42, 0.97), ("CVE-2026-0002", 0.001, 0.05))
# Names, abstractions and Common_Consequences (scopes, technical impacts) after the MITRE catalog;
# scoring derives each weakness's impact class from its consequences (cwe-impact-derivation/1).
_CIA = ["Confidentiality", "Integrity", "Availability"]
MITRE_WEAKNESSES = {
    "CWE-78": ("Improper Neutralization of Special Elements used in an OS Command", "Base", [
        (_CIA + ["Non-Repudiation"], ["Execute Unauthorized Code or Commands", "DoS: Crash, Exit, or Restart",
                                      "Read Files or Directories", "Modify Files or Directories",
                                      "Read Application Data", "Modify Application Data", "Hide Activities"])]),
    "CWE-89": ("Improper Neutralization of Special Elements used in an SQL Command", "Base", [
        (_CIA, ["Execute Unauthorized Code or Commands"]), (["Confidentiality"], ["Read Application Data"]),
        (["Authentication"], ["Gain Privileges or Assume Identity", "Bypass Protection Mechanism"]),
        (["Integrity"], ["Modify Application Data"])]),
    "CWE-120": ("Buffer Copy without Checking Size of Input", "Base", [
        (["Integrity", "Confidentiality", "Availability"], ["Modify Memory", "Execute Unauthorized Code or Commands"]),
        (["Availability"], ["DoS: Crash, Exit, or Restart", "DoS: Resource Consumption (CPU)"])]),
    "CWE-190": ("Integer Overflow or Wraparound", "Base", [
        (["Availability"], ["DoS: Crash, Exit, or Restart", "DoS: Resource Consumption (Memory)", "DoS: Instability"]),
        (["Integrity"], ["Modify Memory"]),
        (["Confidentiality", "Availability", "Access Control"], ["Execute Unauthorized Code or Commands",
                                                                 "Bypass Protection Mechanism"])]),
    "CWE-400": ("Uncontrolled Resource Consumption", "Class", [
        (["Availability"], ["DoS: Crash, Exit, or Restart", "DoS: Resource Consumption (CPU)",
                            "DoS: Resource Consumption (Memory)"])]),
    "CWE-416": ("Use After Free", "Variant", [
        (["Integrity"], ["Modify Memory"]), (["Availability"], ["DoS: Crash, Exit, or Restart"]),
        (_CIA, ["Execute Unauthorized Code or Commands"])]),
    "CWE-829": ("Inclusion of Functionality from Untrusted Control Sphere", "Base", [
        (_CIA, ["Execute Unauthorized Code or Commands"])]),
    "CWE-787": ("Out-of-bounds Write", "Base", [
        (["Integrity"], ["Modify Memory", "DoS: Crash, Exit, or Restart", "Execute Unauthorized Code or Commands"])]),
}
OSV_RECORDS = (
    {"id": "GHSA-aaaa-bbbb-cccc", "modified": "2026-02-01T00:00:00Z", "published": "2026-01-01T00:00:00Z",
     "summary": "requests resource exhaustion", "aliases": ["CVE-2026-0001"],
     "affected": [{"package": {"ecosystem": "PyPI", "name": "requests"},
                   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.31.0"}]}]}]},
    {"id": "GHSA-dddd-eeee-ffff", "modified": "2026-02-01T00:00:00Z", "published": "2026-01-01T00:00:00Z",
     "summary": "requests header leak", "aliases": ["CVE-2026-0002"],
     "affected": [{"package": {"ecosystem": "PyPI", "name": "requests"}}]},
)
FILES = {
    "svc/api/handler.py": ("Python", "import db\ndef get(q):\n    return db.raw(q)\n    print(q)\n"),
    "svc/api/util.py": ("Python", "assert True\n"),
    "native/src/parse.c": ("C", "#include <string.h>\nvoid p(char *s) {\n  char b[8]; strcpy(b, s);\n}\n"
                                "int q(int n) { return n * 4; }\n"),
    "native/src/io.c": ("C", "int r(void) {\n  return 0;\n  system(\"x\"); // nosemgrep\n}\n"),
    ".github/workflows/ci.yml": ("YAML", "on: pull_request_target\njobs:\n  b:\n    steps: []\n"),
}
# Opt-in ``third_party`` fixture: vendored trees at the target root and inside the native component.
THIRD_PARTY_FILES = {
    "third_party/zlib/inflate.c": ("C", "#include <string.h>\nint inflate(char *w) {\n  char b[4]; strcpy(b, w);\n"
                                        "  return 0;\n}\n"),
    "native/third_party/lz4/lz4.c": ("C", "int lz4(char *d, int n) {\n  return d[n];\n}\n"),
}

INDEXING_JOB = "job_review_data_indexing"


@dataclass(frozen=True)
class FixtureRun:
    runs_dir: Path
    run_root: Path
    run_id: str
    target: Path
    snapshot: str
    ids: dict[str, str] = field(default_factory=dict)
    shards: tuple[str, ...] = ()
    feed_pins: dict[str, Any] = field(default_factory=dict)

    @property
    def upstream_handoffs(self) -> dict[str, str]:
        """Exact accepted prerequisites; absent optional publications remain absent."""
        indexing = accepted_handoff(self.run_root, INDEXING_JOB)
        assert indexing is not None, f"missing accepted {INDEXING_JOB} instance in {self.run_root}"
        result = {INDEXING_JOB: indexing.sha256}
        packages = accepted_handoff(self.run_root, "job_review_package_assembly")
        if packages is not None:
            result["job_review_package_assembly"] = packages.sha256
        return result


_SHARD_ARTIFACT_MAP: dict[tuple[str, str], str] = {
    ("job_target_catalog", "source"): "source_files",
    ("job_target_catalog", "components"): "components",
    ("job_target_catalog", "build"): "build_units",
    ("job_evidence_collection", "observations"): "static_tool_observations",
    ("job_codeql_analysis", "observations"): "codeql_observations",
    ("job_ci_configuration_analysis", "observations"): "ci_observations",
    ("job_review_prioritization", "priority"): "priority_items",
    ("job_source_history_analysis", "history"): "history_signals",
    ("job_security_tagging", "tags"): "tag_assignments",
    ("job_review_data_indexing", "precomputed"): "precomputed_products",
    ("job_review_data_indexing", "links"): "cross_domain_links",
}

_JOB_MANIFEST_ARTIFACT: dict[str, str] = {
    "job_target_catalog": "catalog_documents",
    "job_evidence_collection": "static_tool_evidence",
    "job_codeql_analysis": "codeql_plan_and_summary",
    "job_ci_configuration_analysis": "ci_documents",
    "job_review_prioritization": "prioritization_documents",
    "job_source_history_analysis": "history_documents",
    "job_security_tagging": "tagging_documents",
}


def _shard_artifact(artifacts: tuple[Artifact, ...], owner: str, index_name: str, shard_id: str) -> Artifact:
    mapped = _SHARD_ARTIFACT_MAP.get((owner, index_name))
    if shard_id.startswith("fixture-unavailable-"):
        art_name = shard_id.removeprefix("fixture-unavailable-")
        for item in artifacts:
            if item.name == art_name:
                return item
    if mapped is not None:
        for item in artifacts:
            if item.name == mapped:
                return item
    for item in artifacts:
        if item.kind == "sqlite" and index_name in item.indexes:
            return item
    raise LookupError(f"no Artifact for {owner} {index_name}/{shard_id}")


def _publish_instance(
    run_root: Path,
    job_id: str,
    *,
    outputs: dict[str, Any],
    resolved_config_sha256: str = "",
    upstream_attempts: dict[str, str] | None = None,
    terminal_status: str = "SUCCEEDED",
    attempt_id: str = "attempt_0001",
) -> Path:
    instance_dir = run_root / "jobs" / job_id / "default"
    attempt_dir = instance_dir / attempt_id
    (attempt_dir / "out").mkdir(parents=True, exist_ok=True)
    atomic_json(attempt_dir / "claim.json", {
        "schema": "appsec-review/attempt-claim/2",
        "run_id": run_root.name,
        "job_id": job_id,
        "instance": "default",
        "attempt_id": attempt_id,
        "attempt_path": attempt_dir.relative_to(run_root).as_posix(),
        "source_fingerprint": SNAPSHOT,
        "evidence_target_snapshot": SNAPSHOT,
        "resolved_config_sha256": resolved_config_sha256,
        "job_config_sha256": "0" * 64,
        "upstream_attempts": dict(upstream_attempts or {}),
    })
    GapStreamWriter(attempt_dir / "gaps.jsonl", job_id=job_id).close()
    atomic_json(attempt_dir / "result.json", {
        "schema": "appsec-review/unit-execution/2",
        "status": terminal_status,
        "outputs": dict(outputs),
    })
    write_instance_status(
        attempt_dir,
        run_id=run_root.name,
        job_id=job_id,
        instance="default",
        attempt_id=attempt_id,
        terminal_status=terminal_status,
        source_fingerprint=SNAPSHOT,
        job_config_sha256="0" * 64,
        resolved_config_sha256=resolved_config_sha256,
        started_at="2026-10-12T00:00:00Z",
        completed_at="2026-10-12T00:00:01Z",
        duration_ms=1000,
    )
    flip_current_symlink(instance_dir, attempt_id)
    return attempt_dir


def _identity(kind: EntityKind, native: Any) -> str:
    return LogicalIdentity.derive(kind, SNAPSHOT, {"native": native}).value


def publish_feeds(base: Path, *, omit_feeds: Iterable[str] = (), stale_feeds: Iterable[str] = ("osv",),
                  kev_cves: Iterable[str] = KEV_CVES, nvd_records: Iterable[dict] = NVD_RECORDS,
                  mitre_weaknesses: dict[str, tuple] | None = None) -> dict[str, dict[str, Any]]:
    """Publish the fixture reference feeds under ``base/feeds`` and pin them as the indexing job does."""
    omit_feeds, stale_feeds = frozenset(omit_feeds), frozenset(stale_feeds)
    unknown = (omit_feeds | stale_feeds) - set(FEEDS)
    if unknown:
        raise ValueError(f"unknown fixture feeds: {sorted(unknown)}")
    root, work = Path(base) / "feeds", Path(base) / "feed-work"
    roots = {feed: root / feed for feed in FEEDS}
    publishers = {
        "osv": lambda: feeds.publish_osv(roots["osv"], list(OSV_RECORDS), work / "osv"),
        "nvd": lambda: feeds.publish_nvd(roots["nvd"], [dict(item) for item in nvd_records]),
        "kev": lambda: feeds.publish_kev(roots["kev"], feeds.kev_document(
            [feeds.kev_entry(cve) for cve in kev_cves]), work / "kev"),
        "epss": lambda: feeds.publish_epss(roots["epss"], feeds.epss_bytes(EPSS_ROWS), work / "epss"),
        "mitre": lambda: feeds.publish_mitre(roots["mitre"], dict(mitre_weaknesses or MITRE_WEAKNESSES), work / "mitre"),
    }
    for feed in FEEDS:
        if feed in omit_feeds:
            continue
        publishers[feed]()
        age = 30 if feed in stale_feeds else 1
        feeds.set_published_at(roots[feed], (feeds.FIXED_NOW.replace(day=12) - _days(age)).isoformat()
                               .replace("+00:00", "Z"))
    return feeds.pin_feeds(Path(base), roots, overrides=FEED_OVERRIDES)


def _days(count: int):
    from datetime import timedelta
    return timedelta(days=count)


_DEFAULT_CONFIG_CACHE: dict[tuple[str, int, tuple[tuple[str, str], ...]], Any] = {}


def _load_fixture_config(config: Path | None):
    import os
    from appsec_review.config import load_config
    if config is not None:
        return load_config(config)
    config_path = (Path(__file__).resolve().parents[3] / "appsec-review.toml").resolve()
    env_key = tuple(sorted((k, v) for k, v in os.environ.items() if k.startswith("APPSEC_REVIEW_")))
    cache_key = (str(config_path), config_path.stat().st_mtime_ns, env_key)
    cached = _DEFAULT_CONFIG_CACHE.get(cache_key)
    if cached is None:
        cached = load_config(config_path)
        _DEFAULT_CONFIG_CACHE[cache_key] = cached
    return cached


def build_accepted_index_set(base: Path, *, run_id: str = RUN_ID, omit: Iterable[str] = (),
                             runs_dir: Path | None = None,
                             seed: int | None = None, history_change_count: int = 9, history_score: float = 0.9,
                             history_sources: dict[str, str | None] | None = None,
                             omit_feeds: Iterable[str] = (), stale_feeds: Iterable[str] = ("osv",),
                             kev_cves: Iterable[str] = KEV_CVES, nvd_records: Iterable[dict] = NVD_RECORDS,
                             mitre_weaknesses: dict[str, tuple] | None = None,
                             advisory_extra: dict[str, dict[str, Any]] | None = None,
                             secrets: bool = False, secret_extra: dict[str, Any] | None = None,
                             third_party: bool = False, config: Path | None = None,
                             facets: bool | str = False,
                             codeql_flows: Iterable[tuple[int, str, int | None, str]] = (), codeql_line: int = 5,
                             publish_v1_packages: bool = True,
                             extra_components: Mapping[str, tuple[str, str]] | None = None,
                             encodings: Mapping[str, str] | None = None) -> FixtureRun:
    """``extra_components`` adds accepted components as ``{component_id: (root, manifest)}``.

    ``encodings`` names the encoding of the source files that are not UTF-8, by path.
    """
    omit = frozenset(omit)
    unknown = omit - set(SHARDS)
    if unknown:
        raise ValueError(f"unknown fixture shards: {sorted(unknown)}")
    advisory_extra = dict(advisory_extra or {})
    runs_dir = Path(runs_dir) if runs_dir is not None else Path(base) / "runs"
    run_root = runs_dir / run_id
    from appsec_review.runtime.runner import JobRunner
    loaded_cfg = _load_fixture_config(config)
    JobRunner(loaded_cfg)._bind_configuration(run_root)
    target = Path(base) / "target"
    write_run_metadata(
        run_root,
        run_id=run_id,
        source_fingerprint=SNAPSHOT,
        target_sha=SNAPSHOT,
        resolved_config_sha256=loaded_cfg.resolved_sha256,
        target_root=str(target),
    )
    files = dict(FILES)
    if secrets:
        files[SECRET_FILE] = ("C++", SECRET_SOURCE)
    if third_party:
        files.update(THIRD_PARTY_FILES)
    for path, (_language, text) in files.items():
        (target / path).parent.mkdir(parents=True, exist_ok=True)
        (target / path).write_text(text, encoding=(encodings or {}).get(path, "utf-8"))
    shuffle = random.Random(seed).shuffle if seed is not None else (lambda values: None)
    ids: dict[str, str] = {path: _identity(EntityKind.SOURCE_FILE, path) for path in files}
    identities: list[IndexIdentity] = []
    published: list[str] = []

    def location(path: str, line: int) -> SourceLocation:
        data = (target / path).read_bytes()
        return SourceLocation(SNAPSHOT, path, file_sha256(target / path), 0, len(data), line, line, 1, 1,
                              {"fixture": path}, "fixture-exact", 1.0)

    def shard(key: str, name: str, shard_id: str, producer: dict[str, Any], entities: list[EntityRecord],
              relations: Iterable[RelationRecord] = (), coverage: tuple[str, str, str | None] | None = None) -> None:
        if key in omit:
            return
        fingerprint = index_fingerprint(name=name, target_snapshot=SNAPSHOT, producer_artifacts=[{"shard": shard_id}],
                                        tool_identity=producer, parser_identity="fixture/1",
                                        normalizer_identity="fixture/1", mapping_identity="fixture/1")
        owner_job = str(producer["job"])
        artifact_name = _SHARD_ARTIFACT_MAP[(owner_job, name)]
        path = (
            run_root / "jobs" / owner_job / "default" / "attempt_0001"
            / "out" / artifact_name / f"{shard_id}-{fingerprint[:16]}.sqlite"
        )
        builder = IndexBuilder(path, name=name, fingerprint=fingerprint, target_snapshot=SNAPSHOT, shard_id=shard_id)
        entities = list(entities)
        relations = list(relations)
        shuffle(entities)
        shuffle(relations)
        for entity in entities:
            builder.add_entity(entity)
        for relation in relations:
            builder.add_relation(relation)
        coverage = coverage or (shard_id, "complete", None)
        builder.add_coverage(*coverage)
        gaps = (coverage[2],) if coverage[2] else ()
        identities.append(IndexIdentity(name, "appsec-review/retrieval-index/2", builder.build(), fingerprint,
                                        path.relative_to(run_root).as_posix(), producer, gaps, shard_id))
        published.append(key)

    catalog = {"job": "job_target_catalog"}
    shard("source", "source", "default", catalog, [
        EntityRecord(LogicalIdentity.parse(ids[path]), path, path, path, {"language": language, "path": path},
                     location(path, 1)) for path, (language, _text) in files.items()])
    ids["component:svc"] = LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"component_id": "component:0001"}).value
    ids["component:native"] = LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT,
                                                     {"component_id": "component:0002"}).value
    shard("components", "components", "default", catalog, [
        EntityRecord(LogicalIdentity.parse(ids["component:svc"]), "component:0001", "component:0001", "svc",
                     {"component_id": "component:0001", "root": "svc", "manifest": "svc/pyproject.toml"}),
        EntityRecord(LogicalIdentity.parse(ids["component:native"]), "component:0002", "component:0002", "native",
                     {"component_id": "component:0002", "root": "native", "manifest": "native/Makefile"}),
        *(EntityRecord(LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"component_id": cid}), cid, cid, root,
                       {"component_id": cid, "root": root, "manifest": manifest})
          for cid, (root, manifest) in (extra_components or {}).items())])
    ids["unit:py-svc"] = LogicalIdentity.derive(EntityKind.BUILD_ACTION, SNAPSHOT, {"id": "py-svc"}).value
    ids["unit:native-main"] = LogicalIdentity.derive(EntityKind.BUILD_ACTION, SNAPSHOT, {"id": "native-main"}).value
    shard("build", "build", "default", catalog, [
        EntityRecord(LogicalIdentity.parse(ids["unit:py-svc"]), "py-svc", "pip", "py-svc",
                     {"build_unit_id": "py-svc", "root": "svc", "build_system": "pip", "languages": ["Python"]}),
        EntityRecord(LogicalIdentity.parse(ids["unit:native-main"]), "native-main", "make", "native-main",
                     {"build_unit_id": "native-main", "root": "native", "build_system": "make", "languages": ["C"]})])

    def observation(key: str, tool: str, rule: str, severity: str | None, path: str | None, line: int,
                    **extra: Any) -> EntityRecord:
        ids[key] = _identity(EntityKind.TOOL_OBSERVATION, key)
        payload = {"tool_id": tool, "native_rule_id": rule, "category": "source_sast",
                   "message": f"{rule} lead", **({"native_severity": severity} if severity else {}), **extra}
        return EntityRecord(LogicalIdentity.parse(ids[key]), key, rule, f"{rule} {tool}", payload,
                            location(path, line) if path else None)

    def observed(key: str, path: str) -> RelationRecord:
        return RelationRecord(RelationKind.OBSERVED_AT, ids[key], ids[path], True, 1.0)

    evidence = {"job": "job_evidence_collection"}
    semgrep = [
        observation("sast_high", "tool-semgrep", "py.sqli", "ERROR", "svc/api/handler.py", 3,
                    rule_mapping={"cwe": ["CWE-89"]}, language="Python"),
        observation("sast_critical", "tool-semgrep", "c.strcpy", "CRITICAL", "native/src/parse.c", 3,
                    rule_mapping={"cwe": ["CWE-120"]}, language="C"),
        observation("sast_unknown", "tool-semgrep", "c.weird", "SEVERE-ISH", "native/src/io.c", 1, language="C"),
        observation("sast_suppressed", "tool-semgrep", "c.system", "HIGH", "native/src/io.c", 3,
                    rule_mapping={"cwe": "CWE-78"}, language="C"),
        observation("sast_medium", "tool-semgrep", "py.print", "WARNING", "svc/api/handler.py", 4, language="Python"),
        observation("sast_low", "tool-semgrep", "py.assert", "LOW", "svc/api/util.py", 1, language="Python"),
        observation("sast_unlocated", "tool-semgrep", "py.eval", "HIGH", None, 1, language="Python"),
    ]
    semgrep_relations = [observed("sast_high", "svc/api/handler.py"), observed("sast_critical", "native/src/parse.c"),
                         observed("sast_suppressed", "native/src/io.c")]
    if third_party:
        semgrep.append(observation("sast_vendored_high", "tool-semgrep", "c.strcpy", "ERROR",
                                   "third_party/zlib/inflate.c", 3, rule_mapping={"cwe": ["CWE-120"]}, language="C"))
        semgrep_relations.append(observed("sast_vendored_high", "third_party/zlib/inflate.c"))
    shard("semgrep", "observations", "semgrep", {**evidence, "producer": "tool-semgrep"}, semgrep,
          semgrep_relations)
    if third_party:
        # cppcheck rows as the adapter indexes them: native severity error/warning/style, category source_sast.
        shard("cppcheck", "observations", "cppcheck", {**evidence, "producer": "tool-cppcheck"}, [
            observation("cppcheck_vendored_high", "tool-cppcheck", "arrayIndexOutOfBounds", "error",
                        "native/third_party/lz4/lz4.c", 2, language="C"),
            observation("cppcheck_vendored_style", "tool-cppcheck", "variableScope", "style",
                        "third_party/zlib/inflate.c", 3, language="C"),
            observation("cppcheck_style", "tool-cppcheck", "unusedStructMember", "style", "native/src/parse.c", 5,
                        language="C"),
            observation("cppcheck_medium", "tool-cppcheck", "nullPointerRedundantCheck", "warning",
                        "native/src/parse.c", 2, language="C"),
        ], [observed("cppcheck_vendored_high", "native/third_party/lz4/lz4.c"),
            observed("cppcheck_style", "native/src/parse.c"), observed("cppcheck_medium", "native/src/parse.c")])
    if secrets:
        # The row shape of a real gitleaks observation (--redact; the sanitizing index blanks the rule id).
        ids["secret_key"] = _identity(EntityKind.TOOL_OBSERVATION, "secret_key")
        leaked = {"match": f'kApiKey = "{FIXTURE_SECRET}"', "secret": FIXTURE_SECRET, **(secret_extra or {})}
        shard("gitleaks", "observations", "gitleaks", {**evidence, "producer": "tool-gitleaks"}, [
            EntityRecord(LogicalIdentity.parse(ids["secret_key"]), "evidence-32aeaf3169218fa428defc78",
                         "generic-api-key", "generic-api-key Detected a Generic API Key secret_detection",
                         {"advisory": None, "category": "secret_detection", "component": None,
                          "evidence_id": "evidence-32aeaf3169218fa428defc78", "language": None,
                          "message": "Detected a Generic API Key, potentially exposing access to various services "
                                     "and sensitive operations.",
                          "native_rule_id": "<redacted>", "native_severity": "UNKNOWN", "package": None,
                          "severity": "UNKNOWN", "tool_id": "tool-gitleaks", **leaked},
                         location(SECRET_FILE, 2))], [observed("secret_key", SECRET_FILE)])
    shard("opengrep", "observations", "opengrep", {**evidence, "producer": "tool-opengrep"},
          [observation("sast_duplicate", "tool-opengrep", "c.strcpy-og", "HIGH", "native/src/parse.c", 3,
                       rule_mapping={"cwe": ["CWE-120"]}, language="C")],
          [observed("sast_duplicate", "native/src/parse.c")])
    # The path steps codeql_high reports, as (code flow, file, line or None for an unmapped step, message).
    flows = []
    for ordinal, (code_flow, path, line, message) in enumerate(codeql_flows, start=1):
        where = ({"path": path, "start_line": line, "file_sha256": file_sha256(target / path)} if line else
                 {"path": None, "start_line": None, "candidates": [path], "ambiguous": False})
        flows.append({"ordinal": ordinal, "code_flow": code_flow, "thread_flow": 0, "message": message,
                      "location": where, "supporting": True})
    shard("codeql", "observations", "codeql-cpp-native", {"job": "job_codeql_analysis", "language": "cpp",
                                                          "build_unit_id": "native-main"},
          [observation("codeql_high", "codeql", "cpp/unbounded-write", None, "native/src/parse.c", codeql_line,
                       producer="codeql", producer_level="warning", security_severity="8.1", language="C",
                       **({"flows": flows, "supporting_relations": [step["ordinal"] for step in flows]}
                          if flows else {}))])

    def advisory(key: str, advisory_id: str, **extra: Any) -> EntityRecord:
        ids[key] = _identity(EntityKind.TOOL_OBSERVATION, key)
        return EntityRecord(LogicalIdentity.parse(ids[key]), key, advisory_id, f"requests {advisory_id}",
                            {"tool_id": "tool-osv-scanner", "category": "vulnerability_matching",
                             "package": "requests", "version": "2.0.0", "advisory": advisory_id,
                             "message": f"requests is affected by {advisory_id}", **extra},
                            location("svc/api/handler.py", 1))
    shard("osv", "observations", "osv_scanner", {**evidence, "producer": "tool-osv-scanner"},
          [advisory("dep_high", "GHSA-aaaa-bbbb-cccc", **{"cvss_score": 7.5, "native_severity": "MODERATE",
                                                          "aliases": ["CVE-2026-0001"], "cwe_ids": ["CWE-400"],
                                                          **advisory_extra.get("dep_high", {})}),
           advisory("dep_low", "GHSA-dddd-eeee-ffff", **{"native_severity": "LOW",
                                                         **advisory_extra.get("dep_low", {})})])

    def ci(key: str, rule: str, severity: str, line: int) -> EntityRecord:
        ids[key] = _identity(EntityKind.TOOL_OBSERVATION, key)
        return EntityRecord(LogicalIdentity.parse(ids[key]), key, rule, f"github {rule}",
                            {"tool_id": "ci-static-rules", "native_rule_id": rule, "provider": "github",
                             "category": "untrusted-trigger-execution", "severity": severity,
                             "rule_mapping": {"cwe": ["CWE-829"]},
                             "message": f"{rule} in workflow"}, location(".github/workflows/ci.yml", line))
    shard("ci", "observations", "ci_github", {"job": "job_ci_configuration_analysis", "provider": "github"},
          [ci("ci_high", "untrusted-checkout", "high", 1), ci("ci_medium", "unpinned-action", "medium", 4)])

    ids["priority:handler"] = LogicalIdentity.derive(EntityKind.PRIORITY_ITEM, SNAPSHOT,
                                                     {"item_id": "file:svc/api/handler.py"}).value
    ids["priority:parse"] = LogicalIdentity.derive(EntityKind.PRIORITY_ITEM, SNAPSHOT,
                                                   {"item_id": "file:native/src/parse.c"}).value
    shard("priority", "priority", "review-prioritization", {"job": "job_review_prioritization"}, [
        EntityRecord(LogicalIdentity.parse(ids["priority:handler"]), "file:svc/api/handler.py", "handler.py",
                     "priority", {"scope": "file", "path": "svc/api/handler.py", "rank": 1, "score": 77.0},
                     location("svc/api/handler.py", 1)),
        EntityRecord(LogicalIdentity.parse(ids["priority:parse"]), "file:native/src/parse.c", "parse.c",
                     "priority", {"scope": "file", "path": "native/src/parse.c", "rank": 2, "score": 55.0},
                     location("native/src/parse.c", 1))])
    ids["history:parse"] = LogicalIdentity.derive(EntityKind.HISTORY_SIGNAL, SNAPSHOT,
                                                  {"scope": "file", "path": "native/src/parse.c"}).value
    ids["hotspot:parse"] = _identity(EntityKind.HOTSPOT, "hotspot:file:native/src/parse.c")
    history_rows = [
        EntityRecord(LogicalIdentity.parse(ids["history:parse"]), "file:native/src/parse.c", "parse.c", "history",
                     {"change_count": history_change_count, "sii": {"rank": 1, "tier": 1, "score": history_score}},
                     location("native/src/parse.c", 1)),
        EntityRecord(LogicalIdentity.parse(ids["hotspot:parse"]), "hotspot:file:native/src/parse.c", "parse.c",
                     "hotspot", {"rank": 1, "tier": 1, "score": 0.8}, location("native/src/parse.c", 1))]
    # One shard per source root; a root with a reason has no history, as the history job records it.
    for root, gap in (history_sources or {".": None}).items():
        producer = {"job": "job_source_history_analysis", "vcs": "git", **({} if root == "." else {"source_id": root})}
        shard("history", "history", "git-history" if root == "." else f"git-history-{root}", producer,
              history_rows if gap is None else [],
              coverage=("git-history", "unavailable" if gap else "complete", gap))
    tags = []
    for number, (path, tag) in enumerate((("svc/api/handler.py", "asvs:v5-input"),
                                          ("svc/api/handler.py", "cwe:89"), ("native/src/parse.c", "cwe:120"))):
        ids[f"tag:{number}"] = LogicalIdentity.derive(EntityKind.TAG_ASSIGNMENT, SNAPSHOT,
                                                      {"assignment_id": f"tag-{number}"}).value
        tags.append(EntityRecord(LogicalIdentity.parse(ids[f"tag:{number}"]), f"tag-{number}", tag, f"{tag} {path}",
                                 {"tag": tag, "subject": {"kind": "file", "path": path, "logical_id": ids[path]}},
                                 location(path, 1)))
    shard("tags", "tags", "security-domain", {"job": "job_security_tagging", "family": "security_domain"}, tags)
    if facets:
        # Collation facets (T-5008) as the tagging job publishes them: the svc handler is an HTTP login route,
        # the native parser a CLI; each component carries its target class.
        facet_rows = []
        svc_web = [
            ("svc/api/handler.py", "component:0001", "declared", "role:auth"),
            ("svc/api/handler.py", "component:0001", "declared", "mechanism:http"),
            ("svc/api/handler.py", "component:0001", "declared", "mechanism:networked-listener"),
            ("svc/api/handler.py", "component:0001", "declared", "role:session"),
            ("svc/api/handler.py", "component:0001", "derived", "trust:user-tainted"),
            ("svc/api/handler.py", "component:0001", "derived", "exposure:client-facing"),
            ("svc/api/handler.py", "component:0001", "derived", "asset:credentials"),
            ("svc/api/handler.py", "component:0001", "derived", "state:session"),
            (None, "component:0001", "derived", "target:web-api"),
        ]
        # facets="cli": the svc handler is a command-line tool (T-5008 Done-when (c), a target that admits
        # neither ASVS nor MASVS).
        svc_cli = [
            ("svc/api/handler.py", "component:0001", "declared", "mechanism:cli"),
            ("svc/api/handler.py", "component:0001", "derived", "trust:user-tainted"),
            ("svc/api/handler.py", "component:0001", "derived", "exposure:operator-only"),
            (None, "component:0001", "derived", "target:cli"),
        ]
        # facets="network-service": the svc handler is a raw-socket (non-HTTP) listener started from the
        # command line (run 2026-11-16-0005): ASVS admits its transport-agnostic chapters only.
        svc_network = [
            ("svc/api/handler.py", "component:0001", "declared", "mechanism:cli"),
            ("svc/api/handler.py", "component:0001", "declared", "mechanism:networked-listener"),
            ("svc/api/handler.py", "component:0001", "declared", "role:session"),
            ("svc/api/handler.py", "component:0001", "derived", "trust:user-tainted"),
            ("svc/api/handler.py", "component:0001", "derived", "exposure:client-facing"),
            (None, "component:0001", "derived", "target:cli"),
            (None, "component:0001", "derived", "target:network-service"),
        ]
        native_cli = [
            ("native/src/parse.c", "component:0002", "declared", "mechanism:cli"),
            ("native/src/parse.c", "component:0002", "derived", "trust:user-tainted"),
            ("native/src/parse.c", "component:0002", "derived", "exposure:operator-only"),
            (None, "component:0002", "derived", "target:cli"),
        ]
        # facets="android": the native component is an Android application (MASVS applies).
        native_android = [
            ("native/src/parse.c", "component:0002", "declared", "component:android-mobile"),
            (None, "component:0002", "derived", "target:mobile"),
        ]
        # facets="native-network-service": the C/C++ component is the raw-socket listener (T-5013), as the
        # smoke-cpp request server of run 2026-11-16-0005; the svc handler stays an HTTP route.
        native_network = [
            ("native/src/parse.c", "component:0002", "declared", "mechanism:cli"),
            ("native/src/parse.c", "component:0002", "declared", "mechanism:networked-listener"),
            ("native/src/parse.c", "component:0002", "declared", "role:session"),
            ("native/src/parse.c", "component:0002", "derived", "trust:user-tainted"),
            ("native/src/parse.c", "component:0002", "derived", "exposure:client-facing"),
            (None, "component:0002", "derived", "target:cli"),
            (None, "component:0002", "derived", "target:network-service"),
        ]
        facet_specs = [
            *(svc_cli if facets == "cli" else svc_network if facets == "network-service" else svc_web),
            *(native_android if facets == "android" else native_network if facets == "native-network-service"
              else native_cli),
        ]
        for number, (path, component_id, basis, tag) in enumerate(facet_specs):
            assignment_id = "tag:" + hashlib.sha256(f"facet-{number}-{tag}".encode()).hexdigest()
            ids[f"facet:{tag}:{path or component_id}"] = LogicalIdentity.derive(
                EntityKind.TAG_ASSIGNMENT, SNAPSHOT, {"assignment_id": assignment_id}).value
            component_key = "component:svc" if component_id == "component:0001" else "component:native"
            subject = ({"kind": "source_file", "logical_id": ids[path], "path": path, "component_id": component_id}
                       if path else {"kind": "component", "logical_id": ids[component_key], "component_id": component_id})
            payload = {"schema": "appsec-review/tag-assignment/1", "tag": tag, "namespace": tag.split(":", 1)[0],
                       "family": "code_facts", "basis": basis, "assignment_id": assignment_id, "subject": subject,
                       "producer": {"name": "collation", "rule_id": "fixture"}, "evidence": [], "derived_from": [],
                       "confidence": "high"}
            facet_rows.append(EntityRecord(LogicalIdentity.parse(ids[f"facet:{tag}:{path or component_id}"]),
                                           assignment_id, tag, f"{tag} {path or component_id}", payload,
                                           location(path, 1) if path else None))
        shard("facets", "tags", "facets", {"job": "job_security_tagging", "family": "code_facts"}, facet_rows)

    pins = publish_feeds(base, omit_feeds=omit_feeds, stale_feeds=stale_feeds, kev_cves=kev_cves,
                         nvd_records=nvd_records, mitre_weaknesses=mitre_weaknesses)

    idx_attempt = run_root / "jobs" / INDEXING_JOB / "default" / "attempt_0001"
    derived_stage = idx_attempt / "_derived_stage"

    def _stage_derived_doc(document: dict[str, Any]) -> IndexIdentity:
        raw = dict(document["index_identity"])
        fp = str(document["fingerprint"])
        s_id = str(raw.get("shard_id", "default"))
        idx_name = str(raw["name"])
        src_sqlite = run_root / str(raw["relative_path"])
        dest_sqlite = idx_attempt / "out" / "precomputed_products" / f"{s_id}-{fp[:16]}.sqlite"
        atomic_bytes(dest_sqlite, src_sqlite.read_bytes())
        src_ckpt = derived_stage / "checkpoints" / idx_name / s_id / f"{fp}.json"
        if src_ckpt.is_file():
            dest_ckpt = idx_attempt / "out" / "derived_checkpoints" / f"{idx_name}-{s_id}-{fp[:16]}.json"
            atomic_bytes(dest_ckpt, src_ckpt.read_bytes())
        raw["sha256"] = file_sha256(dest_sqlite)
        raw["relative_path"] = dest_sqlite.relative_to(run_root).as_posix()
        return IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))})

    def product(key: str, query_set: str, shard_id: str) -> None:
        if key in omit:
            return
        rule = products.product_rule(query_set)
        store = ShardSet(run_root, [asdict(item) for item in identities])
        context = products.ProductContext(run_root, SNAPSHOT, store, {}, {feed: pins[feed] for feed in rule.feeds},
                                          {}, 10_000, rule.version)
        selected = rule.select(store)
        derived = rule.build(context, selected)
        if query_set == "dependency_advisories":
            ids["advisory_fact"] = next(item.identity.value for item in derived.entities
                                        if item.payload["result"]["advisory"] == "GHSA-aaaa-bbbb-cccc")
        document = publish_derived(
            run_root, index="precomputed", shard_id="qs-" + shard_id, job_id="job_review_data_indexing",
            unit_id="precompute." + query_set,
            rule=query_set, rule_version=rule.version, snapshot=SNAPSHOT,
            inputs={"shards": ShardSet.identities(selected),
                    "feeds": {feed: pins[feed].get("manifest_sha256") for feed in rule.feeds}},
            build=lambda: derived, producer={"query_set": query_set},
            output_dir=derived_stage)
        identities.append(_stage_derived_doc(document))
        published.append(key)

    product("dependency_advisories", "dependency_advisories", "dependency-advisories")
    product("reference_intelligence", "reference_intelligence", "reference-intelligence")

    if "scanner_correlation" not in omit:
        syntax_files = {
            "native/src/io.c": {"component_id": "component:0002", "language": "C", "suppression_count": 1,
                                "suppressions": [{"signal_id": "sup-1", "tool": "semgrep", "scope": "line",
                                                  "start_line": 3, "path": "native/src/io.c"}]},
            "native/src/parse.c": {"component_id": "component:0002", "language": "C", "suppression_count": 0,
                                   "suppressions": []},
            "svc/api/handler.py": {"component_id": "component:0001", "language": "Python",
                                   "suppression_count": 0, "suppressions": []},
            "svc/api/util.py": {"component_id": "component:0001", "language": "Python", "suppression_count": 0,
                                "suppressions": []},
        }
        if third_party:
            syntax_files["third_party/zlib/inflate.c"] = {"component_id": None, "language": "C",
                                                         "suppression_count": 0, "suppressions": []}
            syntax_files["native/third_party/lz4/lz4.c"] = {"component_id": "component:0002", "language": "C",
                                                           "suppression_count": 0, "suppressions": []}
        accepted = AcceptedShards(run_root, [asdict(item) for item in identities], SNAPSHOT)
        corr_product = build_scanner_correlation(accepted, {"files": syntax_files}, [], {"menu_partition_size": 50})
        derived = to_derived(corr_product, SNAPSHOT, 10_000)
        document = publish_derived(
            run_root, index="precomputed", shard_id="qs-scanner-correlation", job_id="job_review_data_indexing",
            unit_id="precompute.scanner_correlation", rule="scanner_correlation", rule_version=corr_product.rule_version,
            snapshot=SNAPSHOT, inputs={"shards": corr_product.inputs}, build=lambda: derived,
            producer={"query_set": "scanner_correlation"}, output_dir=derived_stage)
        identities.append(_stage_derived_doc(document))
        published.append("scanner_correlation")

    import shutil as _shutil
    _shutil.rmtree(derived_stage, ignore_errors=True)

    registry = builtin_registry()
    built_jobs = {job_id: registry.build(job_id) for job_id in registry.job_ids()}
    owners = {str(item.producer["job"]) for item in identities} | {INDEXING_JOB}
    for owner in sorted(owners):
        declarations = built_jobs[owner].produces
        owned = [item for item in identities if item.producer["job"] == owner]
        for declaration in declarations:
            if declaration.optional:
                continue
            out_dir = run_root / "jobs" / owner / "default" / "attempt_0001" / "out" / declaration.name
            if declaration.kind == "sqlite" and declaration.indexes:
                prefix = f"jobs/{owner}/default/attempt_0001/out/{declaration.name}/"
                if any(item.relative_path.startswith(prefix) for item in owned):
                    continue
                # Missing fixture evidence stays unavailable, not a fabricated complete dataset.
                index = declaration.indexes[0]
                shard_id = "fixture-unavailable-" + declaration.name
                path = out_dir / (shard_id + ".sqlite")
                empty = IndexBuilder(path, name=index, fingerprint="f" * 64, target_snapshot=SNAPSHOT,
                                     shard_id=shard_id)
                gap = "fixture does not supply " + declaration.name
                empty.add_coverage(declaration.name, "unavailable", gap)
                identities.append(IndexIdentity(index, "appsec-review/retrieval-index/2", empty.build(), "f" * 64,
                    path.relative_to(run_root).as_posix(),
                    {"job": owner, "unit": (declaration.step or "publish") + ".fixture"},
                    (gap,), shard_id))
            elif declaration.kind == "json" and owner != INDEXING_JOB:
                if declaration.name != _JOB_MANIFEST_ARTIFACT.get(owner):
                    atomic_json(out_dir / "inputs.json", {
                        "schema": declaration.schema or "appsec-review/fixture-placeholder/1",
                        "run_id": run_id,
                        "source_fingerprint": SNAPSHOT,
                    })

    identities = [IndexIdentity(**{**asdict(item), "producer": {
        **item.producer,
        "unit": (_shard_artifact(built_jobs[str(item.producer["job"])].produces,
                                 str(item.producer["job"]), item.name, item.shard_id).step or "publish") + ".fixture",
    }}) for item in identities]

    manifest_path = idx_attempt / "out" / "index_manifest" / "index-manifest.json"
    write_manifest(manifest_path, run_id=run_id, target_snapshot=SNAPSHOT, target_root=target, indexes=identities)
    atomic_bytes(idx_attempt / "out" / "accepted_index_manifest" / "index-manifest.json", manifest_path.read_bytes())
    manifest = {"path": manifest_path.relative_to(run_root).as_posix(), "sha256": file_sha256(manifest_path)}
    inputs_path = idx_attempt / "out" / "accepted_input_summary" / "accepted-inputs.json"

    from appsec_review.storage.validation import validation_scope
    with validation_scope(run_root):
        handoffs: dict[str, dict[str, Any]] = {}
        for owner in sorted(owners - {INDEXING_JOB}):
            owned = [item for item in identities if item.producer["job"] == owner]
            manifest_art = _JOB_MANIFEST_ARTIFACT[owner]
            owner_manifest_path = (
                run_root / "jobs" / owner / "default" / "attempt_0001" / "out" / manifest_art / "index-manifest.json"
            )
            write_manifest(owner_manifest_path, run_id=run_id, target_snapshot=SNAPSHOT,
                           target_root=target, indexes=owned)
            owner_manifest = {
                "path": owner_manifest_path.relative_to(run_root).as_posix(),
                "sha256": file_sha256(owner_manifest_path),
            }
            completion = "COMPLETED_WITH_GAPS" if any(item.gaps for item in owned) else "SUCCEEDED"
            _publish_instance(
                run_root,
                owner,
                outputs={item.producer["unit"] + "_" + str(number): {
                    "index_manifest": owner_manifest, "index_identity": asdict(item), "gaps": list(item.gaps),
                    "terminal_status": "COMPLETED_WITH_GAPS" if item.gaps else "SUCCEEDED"}
                    for number, item in enumerate(owned)},
                resolved_config_sha256=loaded_cfg.resolved_sha256,
                terminal_status=completion,
            )
            acc = accepted_handoff(run_root, owner)
            assert acc is not None
            handoffs[owner] = {"sha256": acc.sha256, "path": acc.path,
                               "attempt_id": "attempt_0001",
                               "completion_status": completion}

        resolved = json.loads((run_root / "data/configuration/resolved.json").read_bytes())
        job_steps = {name: sorted(value["steps"]) for name, value in resolved["jobs"].items()}
        from appsec_review.jobs.job_review_data_indexing.job import (
            _unit_statuses, downstream_jobs, owasp_status, sanitizer_status, threat_model_status,
        )
        from appsec_review.runtime.contracts import DispatchClass
        from appsec_review.runtime.selection import resolved_job_is_enabled
        disabled = {key for key, value in resolved["jobs"].items() if not resolved_job_is_enabled(key, value)}
        active = {key for key in job_steps if key not in disabled
                  and built_jobs[key].dispatch is DispatchClass.REVIEW_GRAPH} - downstream_jobs()
        stage_handoffs = {key: handoffs.get(key) for key in sorted(active - {INDEXING_JOB})}
        atomic_json(inputs_path, {
            "schema": "appsec-review/review-data-indexing-inputs/2", "target_snapshot": SNAPSHOT,
            "accepted_manifest": manifest, "shards": [asdict(item) for item in identities
                                                      if item.producer["job"] != INDEXING_JOB],
            "restored_shards": [], "shard_conflicts": [], "registry_jobs": sorted(active),
            "registry_configuration_mismatch": [], "job_steps": {key: job_steps[key] for key in sorted(active)},
            "registered_jobs": list(registry.job_ids()),
            "dispatch_classes": {key: built_jobs[key].dispatch.value for key in registry.job_ids()},
            "file_job_steps": job_steps, "disabled_jobs": sorted(disabled),
            "declarations": {key: [item.name for item in built_jobs[key].produces] for key in sorted(active)},
            "consumes": {key: [name for name in sorted(built_jobs[key].consumed_jobs) if name in active]
                         for key in sorted(active)},
            "handoffs": stage_handoffs, "feeds": pins, "owasp": owasp_status(run_root),
            "threat_model": threat_model_status(run_root),
            "sanitizer": sanitizer_status(run_root, SNAPSHOT, disabled="job_sanitizer_build" in disabled),
            "unit_statuses": {key: _unit_statuses(run_root, accepted_handoff(run_root, key))
                              for key, value in stage_handoffs.items() if value is not None},
            "source_dispositions": None,
        })
        inputs_artifact = {"path": inputs_path.relative_to(run_root).as_posix(), "sha256": file_sha256(inputs_path),
                           "size_bytes": inputs_path.stat().st_size}
        # Populate remaining non-optional JSON artifacts on job_review_data_indexing
        for declaration in built_jobs[INDEXING_JOB].produces:
            if declaration.optional or declaration.kind != "json":
                continue
            if declaration.name in {"index_manifest", "accepted_input_summary"}:
                continue
            atomic_json(idx_attempt / "out" / declaration.name / f"{declaration.name}.json", {
                "schema": declaration.schema or "appsec-review/fixture-placeholder/1",
                "run_id": run_id,
                "target_snapshot": SNAPSHOT,
            })

        idx_completion = (
            "COMPLETED_WITH_GAPS"
            if any(item.gaps for item in identities if item.producer["job"] == INDEXING_JOB)
            else "SUCCEEDED"
        )
        _publish_instance(
            run_root,
            INDEXING_JOB,
            outputs={
                "load.accepted_inputs": {"artifact": inputs_artifact},
                "publish.inventory_index": {"index_manifest": manifest},
                **{item.producer["unit"] + "_" + str(number): {
                    "index_manifest": manifest, "index_identity": asdict(item),
                    "gaps": list(item.gaps),
                    "terminal_status": "COMPLETED_WITH_GAPS" if item.gaps else "SUCCEEDED"}
                   for number, item in enumerate(identities) if item.producer["job"] == INDEXING_JOB},
            },
            resolved_config_sha256=loaded_cfg.resolved_sha256,
            upstream_attempts={key: value["sha256"] for key, value in handoffs.items()},
            terminal_status=idx_completion,
        )
        idx_acc = accepted_handoff(run_root, INDEXING_JOB)
        assert idx_acc is not None
        atomic_json(run_root / "data" / "indices" / "accepted.json", {
            "schema": "appsec-review/accepted-index-set/1", "run_id": run_id,
            "target_snapshot": SNAPSHOT,
            "handoff_path": idx_acc.path, "handoff_sha256": idx_acc.sha256,
            "manifest_path": manifest["path"], "manifest_sha256": manifest["sha256"]})
        if publish_v1_packages and "scanner_correlation" in published:
            _publish_packages(
                run_root,
                manifest_path=manifest_path,
                manifest_sha=manifest["sha256"],
                resolved_config_sha256=loaded_cfg.resolved_sha256,
                indexing_sha=idx_acc.sha256,
            )
    return FixtureRun(runs_dir, run_root, run_id, target, SNAPSHOT, ids, tuple(published), pins)


def _publish_packages(
    run_root: Path,
    *,
    manifest_path: Path,
    manifest_sha: str,
    resolved_config_sha256: str,
    indexing_sha: str,
) -> None:
    from appsec_review.retrieval import RetrievalCore
    from appsec_review.review_packages import publish_review_packages_with_manifest, verify_review_packages
    core = RetrievalCore(
        run_root.parent,
        run_root.name,
        manifest_sha256=manifest_sha,
        manifest_path=manifest_path,
    )
    pkg_job = "job_review_package_assembly"
    pkg_attempt = run_root / "jobs" / pkg_job / "default" / "attempt_0001"
    out_dir = pkg_attempt / "out" / "review_packages"
    directory, _ = publish_review_packages_with_manifest(core, max_page_size=100, output_dir=out_dir)
    document = verify_review_packages(core, directory)
    receipt = {
        "schema": "appsec-review/review-package-assembly/1",
        "accepted_manifest_sha256": core.manifest_sha256,
        "package_directory": directory.relative_to(run_root).as_posix(),
        "content_sha256": document["content_sha256"],
        "manifest_sha256": file_sha256(directory / "manifest.json"),
        "counts": document["counts"],
        "package_count": len(document["packages"]),
        "coverage_gap_count": len(document["coverage_gaps"]),
        "gaps": [item["gap_id"] for item in document["coverage_gaps"]],
    }
    # Top-level *.json inside out/review_packages/ satisfies ASSEMBLED_REVIEW_PACKAGES (*.json)
    # without altering directory (<content_sha256>/) membership checked by verify_review_packages.
    atomic_bytes(out_dir / "manifest.json", (directory / "manifest.json").read_bytes())
    _publish_instance(
        run_root,
        pkg_job,
        outputs={"publication.publish_packages": receipt},
        resolved_config_sha256=resolved_config_sha256,
        upstream_attempts={INDEXING_JOB: indexing_sha},
        terminal_status="COMPLETED_WITH_GAPS" if document["coverage_gaps"] else "SUCCEEDED",
    )


def point_latest_handoff(run_root: Path, handoff_path: Path) -> None:
    """Publish the accepted instance pointer a real indexing attempt leaves; call again after a rewrite."""
    rel_parts = handoff_path.relative_to(run_root).parts
    if len(rel_parts) >= 4 and rel_parts[0] == "jobs":
        job_id, instance, attempt_id = rel_parts[1], rel_parts[2], rel_parts[3]
        flip_current_symlink(run_root / "jobs" / job_id / instance, attempt_id)
        return

    doc = json.loads(handoff_path.read_text(encoding="utf-8"))
    job_id = str(doc.get("job_id", INDEXING_JOB))
    attempt_id = str(doc.get("attempt_id", handoff_path.parent.name))
    outputs = dict(doc.get("result", doc).get("outputs", {}))
    manifest_info = (
        outputs.get("publish.inventory_index", {}).get("index_manifest")
        or outputs.get("acceptance.publish_handoff", {}).get("index_manifest")
    )
    attempt_dir = run_root / "jobs" / job_id / "default" / attempt_id
    if isinstance(manifest_info, dict) and "path" in manifest_info:
        src_manifest = run_root / str(manifest_info["path"])
        if src_manifest.is_file():
            dest_manifest = attempt_dir / "out" / "index_manifest" / "index-manifest.json"
            if src_manifest.resolve() != dest_manifest.resolve():
                atomic_bytes(dest_manifest, src_manifest.read_bytes())
    _publish_instance(
        run_root,
        job_id,
        outputs=outputs,
        terminal_status=str(doc.get("completion_status", "SUCCEEDED")),
        attempt_id=attempt_id,
    )


def shard_path(fixture: FixtureRun, name: str, shard_id: str) -> Path:
    """Physical path of one accepted shard, for tamper tests."""
    pointer_path = fixture.run_root / "data" / "indices" / "accepted.json"
    if pointer_path.is_file():
        pointer = json.loads(pointer_path.read_text(encoding="utf-8"))
        manifest_file = fixture.run_root / str(pointer["manifest_path"])
        if manifest_file.is_file():
            manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
            for entry in manifest.get("indexes", ()):
                if entry.get("name") == name and entry.get("shard_id", "default") == shard_id:
                    return fixture.run_root / str(entry["relative_path"])
    found = sorted((fixture.run_root / "jobs").glob(f"*/default/*/out/*/{shard_id}-*.sqlite"))
    if len(found) != 1:
        raise LookupError(f"fixture shard not found: {name}/{shard_id}")
    return found[0]
