"""First indexing batch: dataset inventory/audit, SAST lead menus, build facts, metric vectors,
stage-1 products, cross-domain links, MCP routes and offline FTS image validation."""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil

from tests.container_fixture import copy_containers
import sqlite3
import subprocess
import sys
import tomllib
from typing import Any

import pytest

from tests.handoff_fixture import write_fixture_handoff
from appsec_review.config import load_config
from appsec_review.graph.contract import GRAPH_INDEX, Family
from appsec_review.indexing import fts_worker, input_matrix, inventory, matrix, products
from appsec_review.indexing.store import ShardSet
from appsec_review.mcp.schema import TOOLS
from appsec_review.retrieval.precomputed import QUERY_SETS, RETIRED_GRAPH_SETS
from appsec_review.runtime.datasets import DatasetDeclaration, artifact_only, dataset_contract
from appsec_review.indexing.build_facts import classify_command, classify_environment
from appsec_review.indexing.store import AcceptedHandoff
from appsec_review.mcp import RetrievalMcpAdapter
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind, RelationRecord,
    RetrievalCore, SourceLocation, index_fingerprint, write_manifest,
)
from appsec_review.retrieval.observations import SEVERITY_RULE, normalize_reported_severity
from appsec_review.jobs.job_review_data_indexing import build_job
from appsec_review.jobs.job_evidence_collection.datasets import DATASETS as EVIDENCE_DATASETS
from appsec_review.jobs.job_review_prioritization.datasets import DATASETS as PRIORITY_DATASETS
from appsec_review.jobs.job_review_package_assembly import build_job as build_package_job
from appsec_review.runtime.runner import JobRunner
from appsec_review.storage import atomic_json, file_sha256


ROOT = Path(__file__).resolve().parents[1]
FOLLOW_UP_SETS = ("hotspot_context", "review_package", "redacted_secret_exposure", "contract_enforcement",
                  "deployment_exposure", "test_intent")
TOOL = ROOT / "containers" / "tools" / "sqlite-fts" / "sqlite_fts.py"
SNAPSHOT = "target-sha256:" + "7" * 64
SECRETS = ("supersecretvalue", "hunter2plaintext", "/tmp/evil.so", "/home/user/secret")


def test_scanner_menu_partition_fits_review_package_page() -> None:
    jobs = tomllib.loads((ROOT / "appsec-review.toml").read_text(encoding="utf-8"))["jobs"]
    partition = jobs["job_review_data_indexing"]["settings"]["menu_partition_size"]
    page = jobs["job_review_package_assembly"]["settings"]["max_page_size"]
    assert 1 <= partition <= page <= 100


def test_dependency_inventory_candidates_enter_bounded_osv_advisory_lookup() -> None:
    database = sqlite3.connect(":memory:")
    database.execute("CREATE TABLE package(advisory_id TEXT, ecosystem TEXT, name TEXT)")
    database.executemany("INSERT INTO package VALUES (?, ?, ?)", [
        ("GHSA-npm", "npm", "@scope/widget"),
        ("PYSEC-native", "PyPI", "native-lib"),
        ("GHSA-native", "Go", "native-lib"),
    ])
    dependencies = [
        {"identity": "asr:dependency_package:" + "1" * 64,
         "payload": {"name": "@scope/widget", "version": "2.0.0",
                     "purl": "pkg:npm/%40scope/widget@2.0.0", "maximal_exposure": "PROD",
                     "resolution_basis": "package_metadata"}},
        {"identity": "asr:dependency_package:" + "2" * 64,
         "payload": {"name": "native-lib", "version": None, "purl": None,
                     "maximal_exposure": "PROD", "resolution_basis": "linker_evidence"}},
        {"identity": "asr:dependency_package:" + "3" * 64, "payload": {}},
    ]

    pairs, coverage, gaps = products._inventory_advisory_pairs(database, dependencies, max_pairs=10)

    assert {(row["advisory"], row["identity_basis"]) for row in pairs} == {
        ("GHSA-npm", "purl-ecosystem-and-name"),
        ("PYSEC-native", "name-only"),
        ("GHSA-native", "name-only"),
    }
    assert all(row["applicability_verified"] is False for row in pairs)
    assert {row["dependency_identity"] for row in pairs} == {
        dependencies[0]["identity"], dependencies[1]["identity"]}
    assert any(state == "partial" and "version applicability" in str(reason)
               for _area, state, reason in coverage)
    assert any("unresolved_dependency_identity" in gap for gap in gaps)


def test_dependency_advisory_selection_includes_heuristic_inventory() -> None:
    class Shards:
        def select(self, *, index, job=None):
            return ({"name": index, "producer": {"job": job}},)

    selected = products._select_dependency_advisories(Shards())

    assert any(row["name"] == "inventory" and
               row["producer"]["job"] == "job_dependency_intelligence" for row in selected)
    # The native advisory lookup publishes an observations shard under the same job.
    assert any(row["name"] == "observations" and
               row["producer"]["job"] == "job_dependency_intelligence" for row in selected)
    assert "native-advisory" in products.ADVISORY_SCANNER_SHARDS


def test_dependency_inventory_osv_match_publishes_unverified_cve_lead(tmp_path: Path) -> None:
    shard_path = tmp_path / "data/indices/inventory/dependencies.sqlite"
    builder = IndexBuilder(shard_path, name="inventory", fingerprint="f" * 64,
                           target_snapshot=SNAPSHOT, shard_id="dependency-intelligence")
    dependency = LogicalIdentity.derive(EntityKind.DEPENDENCY_PACKAGE, SNAPSHOT, {"name": "widget"})
    builder.add_entity(EntityRecord(
        dependency, "dependency-widget", "widget", "dependency widget",
        {"name": "widget", "version": "2.0.0", "purl": "pkg:npm/widget@2.0.0",
         "maximal_exposure": "PROD", "resolution_basis": "model_inference"}))
    builder.add_coverage("dependency-widget", "complete")
    shard_sha = builder.build()
    identity = IndexIdentity(
        "inventory", "appsec-review/retrieval-index/2", shard_sha, "f" * 64,
        shard_path.relative_to(tmp_path).as_posix(), {"job": "job_dependency_intelligence"}, (),
        "dependency-intelligence")

    feed_dir = tmp_path / "feeds/osv"
    feed_db = feed_dir / "index/osv.sqlite"
    feed_db.parent.mkdir(parents=True)
    with sqlite3.connect(feed_db) as database:
        database.executescript("""
            CREATE TABLE advisory(id TEXT PRIMARY KEY, modified TEXT, published TEXT, withdrawn TEXT,
                                  summary TEXT, raw_json TEXT);
            CREATE TABLE package(advisory_id TEXT, ecosystem TEXT, name TEXT);
            CREATE TABLE alias(advisory_id TEXT, alias TEXT);
        """)
        database.execute("INSERT INTO advisory VALUES (?, ?, ?, ?, ?, ?)", (
            "GHSA-widget", "2026-01-02", "2026-01-01", None, "candidate advisory",
            json.dumps({"affected": [{"package": {"name": "widget"}, "ranges": []}]})))
        database.execute("INSERT INTO package VALUES (?, ?, ?)", ("GHSA-widget", "npm", "widget"))
        database.execute("INSERT INTO alias VALUES (?, ?)", ("GHSA-widget", "CVE-2026-1234"))

    shards = ShardSet(tmp_path, (asdict(identity),))
    feeds = {
        "osv": {"status": "pinned", "directory": str(feed_dir),
                "files": {"index/osv.sqlite": file_sha256(feed_db)}, "snapshot_id": "osv-fixture"},
        **{name: {"status": "unavailable", "reason": "fixture omits feed"}
           for name in ("nvd", "kev", "epss")},
    }
    context = products.ProductContext(tmp_path, SNAPSHOT, shards, {}, feeds, {}, 100,
                                      "dependency-advisories/test")

    derived = products._build_dependency_advisories(context, (asdict(identity),))

    assert len(derived.entities) == 1
    payload = derived.entities[0].payload
    assert payload["result"]["lookup_bases"] == ["dependency-inventory-osv-lookup"]
    assert payload["result"]["applicability_verified"] is False
    assert payload["result"]["match_exact"] is False
    assert payload["result"]["reference_summary"]["cve_ids"] == ["CVE-2026-1234"]
    assert any("applicability_unverified" in gap for gap in payload["gaps"])
    assert any(relation.target_id == dependency.value for relation in derived.relations)


def _configured(tmp_path: Path, extra: str = ""):
    text = (ROOT / "appsec-review.toml").read_text(encoding="utf-8") + extra
    (tmp_path / "appsec-review.toml").write_text(text, encoding="utf-8")
    copy_containers(ROOT, tmp_path)
    base = load_config(tmp_path / "appsec-review.toml")
    return replace(base, runtime=replace(base.runtime, runs_dir=tmp_path / "runs", data_dir=tmp_path / "data",
                                         metadata_dir=tmp_path / "runs" / "metadata"))


@dataclass
class FakeResult:
    exit_code: int | None
    timed_out: bool
    oom_killed: bool
    image_id: str
    stdout_path: str
    receipt_path: str


class LocalSqliteFts:
    """Runs the pinned tool's script in-process-equivalent, mapping /target and /scratch mounts."""

    def __init__(self, run_root: Path, image_id: str):
        self.run_root, self.image_id, self.calls = run_root, image_id, []

    def execute(self, request) -> FakeResult:
        assert request.tool_id == "tool-sqlite-fts" and request.argv[0] == "/opt/tool/bin/sqlite-fts"
        scratch = request.scratch_root
        scratch.mkdir(parents=True, exist_ok=True)

        def mapped(value: str) -> str:
            for mount, source in (("/target", request.target_root), ("/scratch", scratch)):
                if value == mount or value.startswith(mount + "/"):
                    return str(source) + value[len(mount):]
            return value
        argv = [sys.executable, str(TOOL), *(mapped(item) for item in request.argv[1:])]
        completed = subprocess.run(argv, capture_output=True, check=False)
        (scratch / "raw").mkdir(exist_ok=True)
        (scratch / "raw" / "stdout.bin").write_bytes(completed.stdout)
        atomic_json(scratch / "execution.json", {"tool_id": request.tool_id, "exit_code": completed.returncode})
        self.calls.append(request.argv[1])
        return FakeResult(completed.returncode, False, False, self.image_id,
                          (scratch / "raw" / "stdout.bin").relative_to(self.run_root).as_posix(),
                          (scratch / "execution.json").relative_to(self.run_root).as_posix())


def _location(target: Path, path: str, line: int) -> SourceLocation:
    data = (target / path).read_bytes()
    offsets = [0, *(match.end() for match in re.finditer(b"\n", data))]
    end = offsets[line] if line < len(offsets) else len(data)
    return SourceLocation(SNAPSHOT, path, hashlib.sha256(data).hexdigest(), offsets[line - 1], end, line, line,
                          1, 1, {"fixture": True}, "producer-line-location", 1.0)


def _file_location(target: Path, path: str) -> SourceLocation:
    data = (target / path).read_bytes()
    return SourceLocation(SNAPSHOT, path, hashlib.sha256(data).hexdigest(), 0, len(data), 1,
                          len(data.splitlines()), 1, 1, {"fixture": True}, "tree-sitter-file-span", 1.0)


def _accepted_run(tmp_path: Path, config) -> tuple[str, Path, Path, dict[str, str]]:
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    (target / "src" / "auth.c").write_text("int check(char *in) {\n  char buf[8]; strcpy(buf, in);\n  return 0;\n}\n",
                                           encoding="utf-8")
    (target / "src" / "util.c").write_text("void run(char *c) {\n  /* x */\n  system(c); // nosemgrep\n}\n",
                                           encoding="utf-8")
    runner = JobRunner(config)
    run_id, run_root = runner.runs.create(datetime(2026, 10, 10, tzinfo=timezone.utc))
    runner._bind_configuration(run_root)
    ids: dict[str, str] = {}

    def identity(kind: EntityKind, native: Any) -> str:
        return LogicalIdentity.derive(kind, SNAPSHOT, {"native": native}).value

    for path in ("src/auth.c", "src/util.c"):
        ids[path] = identity(EntityKind.SOURCE_FILE, path)
    shards: list[IndexIdentity] = []

    def shard(name: str, shard_id: str, producer: dict[str, Any], entities: list[EntityRecord],
              relations: list[RelationRecord] = (), coverage: tuple[str, str, str | None] | None = None) -> None:
        fingerprint = index_fingerprint(name=name, target_snapshot=SNAPSHOT, producer_artifacts=[{"shard": shard_id}],
                                        tool_identity=producer, parser_identity="fixture/1",
                                        normalizer_identity="fixture/1", mapping_identity="fixture/1")
        path = run_root / "data" / "indices" / name / shard_id / f"{fingerprint}.sqlite"
        builder = IndexBuilder(path, name=name, fingerprint=fingerprint, target_snapshot=SNAPSHOT, shard_id=shard_id)
        for entity in entities:
            builder.add_entity(entity)
        for relation in relations:
            builder.add_relation(relation)
        builder.add_coverage(*(coverage or (shard_id, "complete", None)))
        shards.append(IndexIdentity(name, "appsec-review/retrieval-index/2", builder.build(), fingerprint,
                                    path.relative_to(run_root).as_posix(), producer, (), shard_id))

    catalog = {"job": "job_target_catalog"}
    shard("source", "default", catalog, [EntityRecord(LogicalIdentity.parse(ids[path]), path, path, path,
                                                      {"language": "C"}, _file_location(target, path))
                                         for path in ("src/auth.c", "src/util.c")])

    def observation(key: str, tool: str, rule: str, severity: str, path: str | None, line: int, **extra: Any):
        ids[key] = identity(EntityKind.TOOL_OBSERVATION, key)
        payload = {"tool_id": tool, "native_rule_id": rule, "native_severity": severity, "category": "source_sast",
                   "message": f"{rule} lead", "language": "C", **extra}
        return EntityRecord(LogicalIdentity.parse(ids[key]), key, rule, f"{rule} {tool}", payload,
                            _location(target, path, line) if path else None)

    semgrep_artifact = identity(EntityKind.EVIDENCE_ARTIFACT, "semgrep-evidence")
    semgrep = [observation("o1", "tool-semgrep", "c.strcpy", "ERROR", "src/auth.c", 2, rule_mapping={"cwe": ["CWE-120"]}),
               observation("o2", "tool-semgrep", "c.system", "CRITICAL", "src/util.c", 3),
               observation("o3", "tool-semgrep", "c.weird", "SEVERE-ISH", "src/util.c", 1),
               observation("o4", "tool-semgrep", "c.style", "WARNING", "src/auth.c", 3),
               EntityRecord(LogicalIdentity.parse(semgrep_artifact), "semgrep", "semgrep evidence", "semgrep", {})]
    shard("observations", "semgrep", {"job": "job_evidence_collection", "producer": "tool-semgrep"}, semgrep,
          [RelationRecord(RelationKind.OBSERVED_AT, ids["o1"], ids["src/auth.c"], True, 1.0),
           RelationRecord(RelationKind.OBSERVED_AT, ids["o2"], ids["src/util.c"], True, 1.0),
           *(RelationRecord(RelationKind.DERIVED_FROM, ids[key], semgrep_artifact, True, 1.0)
             for key in ("o1", "o2", "o3", "o4"))])
    shard("observations", "opengrep", {"job": "job_evidence_collection", "producer": "tool-opengrep"},
          [observation("o5", "tool-opengrep", "c.strcpy-og", "HIGH", "src/auth.c", 2, rule_mapping={"cwe": ["CWE-120"]})],
          coverage=("tool-opengrep", "partial", "opengrep scan timed out on one file"))
    shard("observations", "codeql-cpp-native", {"job": "job_codeql_analysis", "language": "cpp",
                                                "build_unit_id": "native-main"},
          [observation("o6", "codeql", "cpp/overflow", "error", "src/auth.c", 2, producer="codeql",
                       producer_level="error", security_severity="9.8")])
    ids["dep"] = identity(EntityKind.TOOL_OBSERVATION, "dep")
    ids["inv"] = identity(EntityKind.TOOL_OBSERVATION, "inv")
    shard("observations", "osv_scanner", {"job": "job_evidence_collection", "producer": "tool-osv-scanner"},
          [EntityRecord(LogicalIdentity.parse(ids["dep"]), "dep", "GHSA-test-0001", "openssl advisory",
                        {"tool_id": "tool-osv-scanner", "category": "vulnerability_matching", "package": "openssl",
                         "advisory": "GHSA-test-0001", "native_severity": "HIGH"})])
    shard("observations", "syft", {"job": "job_evidence_collection", "producer": "tool-syft"},
          [EntityRecord(LogicalIdentity.parse(ids["inv"]), "inv", "openssl", "openssl package",
                        {"tool_id": "tool-syft", "category": "software_inventory", "package": "openssl",
                         "native_severity": "INFO"})])

    ids["action"] = LogicalIdentity.derive(EntityKind.BUILD_ACTION, SNAPSHOT, {"build_unit_id": "native-main",
                                                                               "command_id": "cmd-1"}).value
    ids["unit"] = identity(EntityKind.COMPILE_UNIT, "auth.c")
    ids["exe"] = identity(EntityKind.EXECUTABLE, "server")
    events_path = run_root / "data" / "build" / "native" / "native-main" / "capture" / "events.jsonl"
    events_path.parent.mkdir(parents=True)
    events_path.write_text(json.dumps({
        "schema": "appsec-review/build-syscall-event/2", "ordinal": 1, "kind": "process_exec", "result": 0,
        "argv": ["/usr/bin/cc", "-c", "-O2", "-fstack-protector-strong", "-D_FORTIFY_SOURCE=2",
                 "-DAPI_TOKEN=supersecretvalue", "-I/target/source/include", "-o", "/target/source/build/auth.o",
                 "/target/source/src/auth.c"],
        "envp": [{"name": "CC", "value": "/usr/bin/gcc", "redacted": False},
                 {"name": "GITHUB_TOKEN", "value": "<redacted>", "redacted": True},
                 {"name": "MY_PASSWORD", "value": "hunter2plaintext", "redacted": False},
                 {"name": "LD_PRELOAD", "value": "/tmp/evil.so", "redacted": False},
                 {"name": "CFLAGS", "value": "-O2 -fstack-protector-strong -I/home/user/secret", "redacted": False}],
    }, sort_keys=True) + "\n", encoding="utf-8")
    events_sha = file_sha256(events_path)
    shard("build", "language-build", {"job": "job_language_build", "unit": "acceptance.publish_handoff"}, [
        EntityRecord(LogicalIdentity.parse(ids["action"]), "cmd-1", "cc command", "cc compile",
                     {"command_id": "cmd-1", "tool": "cc", "tool_kind": "compiler", "argv_sha256": "a" * 64,
                      "build_unit_id": "native-main", "working_directory": "/target/source",
                      "execution_capture": {"events_sha256": events_sha, "complete": True}}),
        EntityRecord(LogicalIdentity.parse(ids["unit"]), "auth.c", "auth.c compile unit", "compile unit", {})],
        [RelationRecord(RelationKind.GENERATED_FROM, ids["unit"], ids["src/auth.c"], True, 1.0)])
    ids["sec"] = identity(EntityKind.TOOL_OBSERVATION, "sec")
    shard("artifacts", "catalog-native-main", {"job": "job_artifact_indexing"}, [
        EntityRecord(LogicalIdentity.parse(ids["exe"]), "build/server", "server", "executable server",
                     {"build_unit_id": "native-main", "workspace_path": "build/server", "sha256": "b" * 64,
                      "kind": "executable"})],
        [RelationRecord(RelationKind.GENERATED_FROM, ids["exe"], ids["action"], True, 1.0),
         RelationRecord(RelationKind.COMPILES_TO, ids["unit"], ids["exe"], True, 1.0)])
    shard("observations", "artifact-security", {"job": "job_artifact_security_analysis"}, [
        EntityRecord(LogicalIdentity.parse(ids["sec"]), "sec", "no-relro", "binary hardening",
                     {"tool_id": "tool-blint", "category": "binary_hardening", "native_severity": "MEDIUM",
                      "sha256": "b" * 64})],
        [RelationRecord(RelationKind.OBSERVED_AT, ids["sec"], ids["exe"], True, 1.0)])

    ids["priority"] = LogicalIdentity.derive(EntityKind.PRIORITY_ITEM, SNAPSHOT, {"item_id": "file:src/auth.c"}).value
    shard("priority", "review-prioritization", {"job": "job_review_prioritization",
                                              "unit": "publish.index_priority"}, [
        EntityRecord(LogicalIdentity.parse(ids["priority"]), "file:src/auth.c", "src/auth.c", "priority auth",
                     {"item_id": "file:src/auth.c", "scope": "file", "path": "src/auth.c", "language": "C",
                      "rank": 1, "score": 77.0, "features": {"cyclomatic": 7, "cognitive": 9,
                                                              "complexity_density": 0.3,
                                                              "share_above_threshold": None}, "gaps": []},
                     _file_location(target, "src/auth.c"))])
    ids["auth-function"] = identity(EntityKind.PRIORITY_ITEM, "function:src/auth.c:check")
    ids["other-function"] = identity(EntityKind.PRIORITY_ITEM, "function:src/auth.c:other")
    function_location = _file_location(target, "src/auth.c")
    shard("priority", "functions", {"job": "job_review_prioritization"}, [
        EntityRecord(LogicalIdentity.parse(ids["auth-function"]), "function:check", "check", "priority check",
                     {"scope": "function", "language": "C", "features": {}}, function_location),
        EntityRecord(LogicalIdentity.parse(ids["other-function"]), "function:other", "other", "priority other",
                     {"scope": "function", "language": "C", "features": {}},
                     _location(target, "src/auth.c", 4))])
    ids["auth-tag"] = identity(EntityKind.TAG_ASSIGNMENT, "auth-tag")
    ids["lead-tag"] = identity(EntityKind.TAG_ASSIGNMENT, "lead-tag")
    ids["util-tag"] = identity(EntityKind.TAG_ASSIGNMENT, "util-tag")
    shard("tags", "security-tags", {"job": "job_security_tagging"}, [
        EntityRecord(LogicalIdentity.parse(ids["auth-tag"]), "auth-tag", "surface:memory", "tag auth",
                     {"tag": "surface:memory", "basis": "reported", "family": "attack_surface",
                      "subject": {"kind": "source_file", "logical_id": ids["src/auth.c"],
                                  "path": "src/auth.c"}}),
        EntityRecord(LogicalIdentity.parse(ids["lead-tag"]), "lead-tag", "surface:memory", "tag lead",
                     {"tag": "surface:memory", "basis": "reported", "family": "attack_surface",
                      "subject": {"kind": "tool_observation", "logical_id": ids["o1"]}}),
        EntityRecord(LogicalIdentity.parse(ids["util-tag"]), "util-tag", "surface:command", "tag util",
                     {"tag": "surface:command", "basis": "reported", "family": "attack_surface",
                      "subject": {"kind": "source_file", "logical_id": ids["src/util.c"],
                                  "path": "src/util.c"}})])
    ids["ast-check"] = identity(EntityKind.AST_NODE, "check")
    shard("analysis", "cpp-auth-ast", {"job": "job_cpp_compiled_analysis"}, [
        EntityRecord(LogicalIdentity.parse(ids["ast-check"]), "check", "check", "FunctionDecl check",
                     {"kind": "FunctionDecl", "compile_unit_id": "auth-unit"},
                     _location(target, "src/auth.c", 1))])
    ids["history"] = LogicalIdentity.derive(EntityKind.HISTORY_SIGNAL, SNAPSHOT, {"scope": "file", "path": "src/auth.c"}).value
    ids["hotspot"] = identity(EntityKind.HOTSPOT, "hotspot-auth")
    shard("history", "git-history", {"job": "job_source_history_analysis", "vcs": "git"}, [
        EntityRecord(LogicalIdentity.parse(ids["history"]), "file:src/auth.c", "src/auth.c", "history auth",
                     {"lines_added": 40, "lines_deleted": 12, "churn_lines": 52, "relative_churn": 13.0,
                      "change_count": 9, "revision_frequency": 0.75, "author_count": 3, "author_entropy": 1.2,
                      "fix_on_fix_count": 2, "sii": {"rank": 1, "tier": 1, "score": 0.91}},
                     _file_location(target, "src/auth.c")),
        EntityRecord(LogicalIdentity.parse(ids["hotspot"]), "hotspot:file:src/auth.c", "src/auth.c", "hotspot",
                     {"window": {"months": 12}, "rank": 1, "tier": 1, "score": 0.91},
                     _file_location(target, "src/auth.c"))])

    from appsec_review.runtime.registry import builtin_registry
    registry = builtin_registry()
    producers = sorted({item.producer["job"] for item in shards})
    for producer in producers:
        for declaration in registry.build(producer).datasets:
            if declaration.required and declaration.indexes and not any(
                    item.producer["job"] == producer and declaration.claims_shard(item.name, item.shard_id)
                    for item in shards):
                shard(declaration.indexes[0],
                      (declaration.shard_prefixes or ("fixture-" + declaration.output_kind,))[0],
                      {"job": producer, "unit": declaration.step + ".fixture"}, [],
                      coverage=(declaration.output_kind, "unavailable", "fixture omits this producer scope"))
    owned_shards = []
    for item in shards:
        declarations = registry.build(item.producer["job"]).datasets
        claim = max(declarations, key=lambda value: value.claims_shard(item.name, item.shard_id))
        assert claim.claims_shard(item.name, item.shard_id)
        owned_shards.append(replace(item, producer={**item.producer, "unit": claim.step + ".fixture"}))
    shards[:] = owned_shards
    manifest_path = run_root / "data" / "indices" / "manifests" / "fixture-attempt_0001.json"
    write_manifest(manifest_path, run_id=run_id, target_snapshot=SNAPSHOT, target_root=target, indexes=shards)
    manifest = {"path": manifest_path.relative_to(run_root).as_posix(), "sha256": file_sha256(manifest_path)}

    def handoff(job_id: str, artifacts: list[dict[str, str]], outputs: dict[str, Any]) -> tuple[Path, str]:
        attempt = run_root / "data" / "jobs" / job_id / "attempts" / "attempt_0001"
        path = attempt / "handoff.json"
        declarations = registry.build(job_id).datasets
        atomic_json(attempt / "claim.json", {
            "dataset_contract": dataset_contract(
                job_id, sorted({item.step for item in declarations} | {key.split(".")[0] for key in outputs}),
                declarations)})
        outputs = {**outputs, **{
            f"{item.producer['unit'].split('.')[0]}.fixture_{position}": {
                "index_manifest": manifest, "index_identity": asdict(item)}
            for position, item in enumerate(shards) if item.producer["job"] == job_id}}
        artifacts = [*artifacts, manifest, *[
            {"path": item.relative_path, "sha256": item.sha256}
            for item in shards if item.producer["job"] == job_id]]
        write_fixture_handoff(run_root, path, {"job_id": job_id, "attempt_id": "attempt_0001",
                           "status": "ACCEPTED", "completion_status": "SUCCEEDED", "outputs": outputs,
                           "artifacts": artifacts, "source_fingerprint": SNAPSHOT})
        sha = file_sha256(path)
        atomic_json(attempt.parent.parent / "latest.json", {"schema": "appsec-review/latest-handoff/1",
                                                            "attempt_id": "attempt_0001",
                                                            "handoff_path": path.relative_to(run_root).as_posix(),
                                                            "handoff_sha256": sha})
        return path, sha

    syntax_path = (run_root / "data" / "jobs" / "job_review_prioritization" / "attempts" / "attempt_0001" / "steps" /
                   "extract" / "tasks" / "syntax_metrics" / "artifacts" / "syntax.json")
    atomic_json(syntax_path, {"files": {
        "src/util.c": {"component_id": "core", "language": "C", "suppression_count": 1, "suppressions": [
            {"signal_id": "sup-1", "tool": "semgrep", "scope": "line", "start_line": 3, "path": "src/util.c"}]},
        "src/auth.c": {"component_id": "core", "language": "C", "suppression_count": 0, "suppressions": []}}})
    syntax = {"path": syntax_path.relative_to(run_root).as_posix(), "sha256": file_sha256(syntax_path)}
    for producer in producers:
        if producer not in {"job_evidence_collection", "job_language_build", "job_review_prioritization"}:
            handoff(producer, [], {})
    handoff("job_evidence_collection", [], {"evidence_publication.assemble_manifest": {"dispositions": [
        {"tool_id": "tool-semgrep", "terminal_status": "SUCCEEDED"},
        {"tool_id": "tool-opengrep", "terminal_status": "PARTIAL"}]}})
    handoff("job_language_build", [{"path": events_path.relative_to(run_root).as_posix(), "sha256": events_sha}], {})
    priority_handoff, priority_sha = handoff(
        "job_review_prioritization", [manifest, syntax],
        {"extract.syntax_metrics": {"artifact": syntax},
         "publish.index_priority": {"index_manifest": manifest, "index_identity": asdict(next(
             shard for shard in shards if shard.shard_id == "review-prioritization"))}})
    atomic_json(run_root / "data" / "indices" / "accepted.json", {
        "schema": "appsec-review/accepted-index-set/1", "run_id": run_id,
        "handoff_path": priority_handoff.relative_to(run_root).as_posix(), "handoff_sha256": priority_sha,
        "manifest_path": manifest["path"], "manifest_sha256": manifest["sha256"]})
    return run_id, run_root, target, ids


def _run(config, run_id: str, target: Path, executor=None):
    factory = (lambda unit: executor) if executor is not None else None
    return JobRunner(config).run(build_job(executor_factory=factory), run_id=run_id, target_root=target,
                                 source_fingerprint=SNAPSHOT)


def _facts(core: RetrievalCore, query_set: str) -> list[dict[str, Any]]:
    results, cursor = [], None
    while True:
        page = core.query_precomputed(query_set=query_set, limit=100, cursor=cursor)
        results.extend(page["results"])
        cursor = page["pagination"]["next_cursor"]
        if cursor is None:
            return results


def _catalog_fts_image_id() -> str:
    catalog = tomllib.loads((ROOT / "containers" / "catalog.toml").read_text(encoding="utf-8"))
    return next(image["image_id"] for image in catalog["images"] if image["id"] == fts_worker.TOOL_ID)


@pytest.fixture()
def accepted(tmp_path_factory):
    # Shard paths are deep; a short root keeps Windows paths under MAX_PATH.
    tmp_path = tmp_path_factory.mktemp("r")
    config = _configured(tmp_path)
    run_id, run_root, target, ids = _accepted_run(tmp_path, config)
    # Image-ID pins are host-local; the fake reports whatever the catalog currently pins.
    image_id = _catalog_fts_image_id()
    executor = LocalSqliteFts(run_root, image_id)
    outcome = _run(config, run_id, target, executor)
    return config, run_id, run_root, target, ids, outcome, executor


def test_inventory_rejects_truncated_or_unreadable_run_tree(tmp_path: Path, monkeypatch) -> None:
    run_root = tmp_path / "run"
    data = run_root / "data"
    data.mkdir(parents=True)
    (data / "first.json").write_text("{}", encoding="utf-8")
    (data / "second.json").write_text("{}", encoding="utf-8")
    inputs = inventory.InventoryInputs(run_root, "2026-10-10-0001", SNAPSHOT, {}, {}, {}, {}, {}, [], max_files=1)
    truncated = inventory.build_inventory(inputs)
    assert truncated["audit"]["status"] == "FAILED"
    assert "run_tree_truncated" in {item["code"] for item in truncated["audit"]["violations"]}

    original_scandir = os.scandir

    def unreadable(path):
        if Path(path) == data:
            raise PermissionError("simulated unreadable run data")
        return original_scandir(path)

    monkeypatch.setattr(inventory.os, "scandir", unreadable)
    blocked = inventory.build_inventory(replace(inputs, max_files=10))
    assert blocked["audit"]["status"] == "FAILED"
    assert "run_tree_unreadable" in {item["code"] for item in blocked["audit"]["violations"]}


def test_inventory_rehashes_accepted_handoff_artifacts(tmp_path: Path) -> None:
    run_root = tmp_path / "run"
    artifact = run_root / "data" / "artifacts" / "capture.bin"
    artifact.parent.mkdir(parents=True)
    artifact.write_bytes(b"changed after acceptance")
    handoff = AcceptedHandoff("job_test", {"source_fingerprint": SNAPSHOT,
                                          "artifacts": [{"path": artifact.relative_to(run_root).as_posix(),
                                                         "sha256": "0" * 64}]},
                              "1" * 64, "data/jobs/job_test/handoff.json")
    result = inventory.build_inventory(inventory.InventoryInputs(
        run_root, "2026-10-10-0001", SNAPSHOT, {"job_test": []}, {"job_test": []}, {},
        {"job_test": handoff}, {}, []))
    assert "artifact_hash_mismatch" in {item["code"] for item in result["audit"]["violations"]}


def test_inventory_claims_the_runner_written_attempt_input_manifest(tmp_path: Path) -> None:
    # JobRunner pins a merged retrieval input manifest into an attempt that inherits more than one
    # upstream index lineage; the audit must account for it as a runtime receipt, not a stray file.
    run_root = tmp_path / "run"
    attempt = run_root / "data" / "jobs" / "job_test" / "attempts" / "attempt_0001"
    pinned = attempt / "inputs" / "retrieval-manifest.json"
    pinned.parent.mkdir(parents=True)
    pinned.write_text("{}", encoding="utf-8")
    stray = attempt / "inputs" / "other.json"
    stray.write_text("{}", encoding="utf-8")
    result = inventory.build_inventory(inventory.InventoryInputs(
        run_root, "2026-10-10-0001", SNAPSHOT, {"job_test": []}, {"job_test": []}, {}, {}, {}, []))
    unaccounted = {item["subject"] for item in result["audit"]["violations"] if item["code"] == "unaccounted_file"}
    assert unaccounted == {stray.relative_to(run_root).as_posix()}


@pytest.mark.parametrize("attempt", ["attempt_0001", "attempt_0002", "attempt_0042"])
def test_inventory_protects_merged_osv_output_without_claiming_other_task_files(tmp_path: Path,
                                                                              attempt: str) -> None:
    job_id = "job_evidence_collection"
    root = f"data/jobs/{job_id}/attempts/{attempt}/steps"
    merged = tmp_path / root / "vulnerability_matching/tasks/osv_scanner_scan/osv-scanner-merged.json"
    merged.parent.mkdir(parents=True)
    merged.write_text('{"results": []}', encoding="utf-8")
    inputs = inventory.InventoryInputs(
        tmp_path, "2026-10-10-0001", SNAPSHOT,
        {job_id: ["source_sast", "evidence_publication", "vulnerability_matching"]},
        {job_id: EVIDENCE_DATASETS}, {}, {}, {}, [])

    result = inventory.build_inventory(inputs)
    assert result["audit"]["status"] == "PASSED"
    assert result["run_tree"]["unaccounted_count"] == 0
    raw = next(row for row in result["rows"] if row["output_kind"] == "static_tool_io")
    assert raw["disposition"] == "protected"
    assert raw["sensitivity"] == "sensitive"
    assert raw["index"] is None
    assert raw["artifacts"]["file_count"] == 1
    assert raw["exception_reason"]

    strays = {
        f"{root}/vulnerability_matching/tasks/osv_scanner_scan/undeclared.json",
        f"{root}/vulnerability_matching/tasks/osv_scanner_scan/osv-scanner-merged.json.bak",
        f"{root}/vulnerability_matching/tasks/another_scan/osv-scanner-merged.json",
        f"{root}/source_sast/tasks/osv_scanner_scan/osv-scanner-merged.json",
    }
    for relative in strays:
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}", encoding="utf-8")
    result = inventory.build_inventory(inputs)
    assert result["audit"]["status"] == "FAILED"
    assert result["run_tree"]["unaccounted_count"] == len(strays)
    assert {item["subject"] for item in result["audit"]["violations"]
            if item["code"] == "unaccounted_file"} == strays


def test_fts_image_validation_gaps_and_required_mode(tmp_path: Path) -> None:
    run_root = tmp_path / "run"
    path = run_root / "data" / "indices" / "precomputed" / "x.sqlite"
    builder = IndexBuilder(path, name="precomputed", fingerprint="f" * 64, target_snapshot=SNAPSHOT, shard_id="qs-x")
    builder.add_entity(EntityRecord(LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, SNAPSHOT, {"k": 1}), "k",
                                    "lead", "authorization lead text", {}))
    builder.add_coverage("x", "complete")
    shard = {"name": "precomputed", "shard_id": "qs-x", "sha256": builder.build(),
             "relative_path": path.relative_to(run_root).as_posix()}

    def missing():
        raise RuntimeError("cataloged image is not locally available: tool-sqlite-fts")
    from appsec_review.container_runtime import ExecutionRequest
    kwargs = dict(expected_image_id="sha256:" + "1" * 64, request_type=ExecutionRequest, max_records=10,
                  max_input_bytes=10000, max_text_bytes=1000)
    optional = fts_worker.validate_shards(run_root, run_root / "data" / "indexing" / "fts" / "a", [shard],
                                          mode="optional", executor_factory=missing, **kwargs)
    assert optional["status"] == "unavailable" and "not locally available" in optional["gaps"][0]
    with pytest.raises(fts_worker.FtsValidationError):
        fts_worker.validate_shards(run_root, run_root / "data" / "indexing" / "fts" / "b", [shard], mode="required",
                                   executor_factory=missing, **kwargs)
    wrong = LocalSqliteFts(run_root, "sha256:" + "2" * 64)
    mismatch = fts_worker.validate_shards(run_root, run_root / "data" / "indexing" / "fts" / "c", [shard],
                                          mode="optional", executor_factory=lambda: wrong, **kwargs)
    assert mismatch["status"] == "unavailable" and "differs from the pinned catalog id" in mismatch["gaps"][0]
    right = LocalSqliteFts(run_root, "sha256:" + "1" * 64)
    verified = fts_worker.validate_shards(run_root, run_root / "data" / "indexing" / "fts" / "d", [shard],
                                          mode="optional", executor_factory=lambda: right, **kwargs)
    assert verified["status"] == "verified" and verified["probes"][0]["equal"]
    assert verified["secret_pattern_documents"] == 0 and not verified["gaps"]

    class MalformedOutput(LocalSqliteFts):
        def execute(self, request):
            result = super().execute(request)
            if request.argv[1] == "build":
                (self.run_root / result.stdout_path).write_text("not-json", encoding="utf-8")
            return result

    malformed = fts_worker.validate_shards(run_root, run_root / "data" / "indexing" / "fts" / "malformed", [shard],
                                           mode="optional", executor_factory=lambda: MalformedOutput(run_root,
                                                                                                       "sha256:" + "1" * 64),
                                           **kwargs)
    assert malformed["status"] == "unavailable" and "invalid report" in malformed["gaps"][0]
    skipped = fts_worker.validate_shards(run_root, run_root / "data" / "indexing" / "fts" / "e", [shard],
                                         mode="optional", executor_factory=lambda: right,
                                         **{**kwargs, "max_records": 0})
    assert skipped["status"] == "skipped"
    with pytest.raises(fts_worker.FtsValidationError):
        fts_worker.validate_shards(run_root, run_root / "data" / "indexing" / "fts" / "required-bound", [shard],
                                   mode="required", executor_factory=lambda: right,
                                   **{**kwargs, "max_records": 0})

    unsafe_path = path.with_name("unsafe.sqlite")
    unsafe_builder = IndexBuilder(unsafe_path, name="precomputed", fingerprint="e" * 64,
                                  target_snapshot=SNAPSHOT, shard_id="qs-unsafe")
    unsafe_builder.add_entity(EntityRecord(
        LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, SNAPSHOT, {"k": "unsafe"}),
        "unsafe", "unsafe", "token=supersecretvalue", {}))
    unsafe_builder.add_coverage("unsafe", "complete")
    unsafe_shard = {"name": "precomputed", "shard_id": "qs-unsafe", "sha256": unsafe_builder.build(),
                    "relative_path": unsafe_path.relative_to(run_root).as_posix()}
    unsafe_scratch = run_root / "data" / "indexing" / "fts" / "unsafe"
    refused = fts_worker.validate_shards(run_root, unsafe_scratch, [unsafe_shard], mode="optional",
                                         executor_factory=lambda: right, **kwargs)
    assert refused["status"] == "skipped" and "sensitive key/value" in refused["gaps"][0]
    assert not (unsafe_scratch / "input" / "documents.jsonl").exists()


def test_severity_normalization_and_safe_classification_rules() -> None:
    assert normalize_reported_severity({"native_severity": "ERROR"})["value"] == "high"
    assert normalize_reported_severity({"native_severity": "weird"})["value"] == "unknown"
    assert normalize_reported_severity({"tool_id": "tool-spotbugs", "native_severity": "1"})["value"] == "high"
    assert normalize_reported_severity({"tool_id": "tool-x", "native_severity": "1"})["value"] == "unknown"
    assert normalize_reported_severity({"producer_level": "note", "security_severity": "7.5"})["value"] == "high"
    tokens = classify_command(["gcc", "-o", "/home/u/out", "@/tmp/rsp", "-L/opt/x", "-lssl", "main.c"])
    assert [token["kind"] for token in tokens] == ["tool", "output_flag", "output", "response_file", "library_path",
                                                   "library", "source_input"]
    assert tokens[2] == {"ordinal": 2, "kind": "output", "redacted": True, "safe_value": "<external-path>"}
    defines = classify_command(["cc", "-DRELEASE_NAME=publicvalue", "-DNDEBUG=1"])
    assert defines[1] == {"ordinal": 1, "kind": "define", "redacted": True,
                          "safe_value": "-DRELEASE_NAME=<redacted>"}
    assert defines[2] == {"ordinal": 2, "kind": "define", "redacted": False, "safe_value": "-DNDEBUG=1"}
    env = classify_environment(["AWS_SECRET_ACCESS_KEY=abc", "SOURCE_DATE_EPOCH=1700000000", "HOME=/root"])
    assert env["unclassified_variable_count"] == 1
    assert {item["class"] for item in env["environment_facts"]} == {"sensitive_variable", "reproducibility"}
    assert all("abc" not in json.dumps(item) for item in env["environment_facts"])


def test_input_source_matrix_matches_design_document_and_registry() -> None:
    document = (ROOT / "docs" / "architecture" / "indexing-and-query-reuse.md").read_text(encoding="utf-8")
    section = document.split("### Input-source and retrieval matrix", 1)[1].split("\n\n", 3)
    table = next(part for part in section if part.lstrip().startswith("| Input source"))
    rows = [line for line in table.splitlines() if line.startswith("| ") and not line.startswith("| Input source")
            and not line.startswith("|---")]
    assert len(rows) == len(input_matrix.INPUT_SOURCES)
    from appsec_review.runtime.registry import builtin_registry
    registered = set(builtin_registry().job_ids())
    named = {input_matrix.resolve_producer(producer, registered)
             for _source, producers, *_ in input_matrix.INPUT_SOURCES for producer in producers}
    assert registered - input_matrix.INTERNAL_PRODUCERS - {
        "job_review_data_indexing", "job_review_package_assembly", "job_document_issue_analysis"} <= named
    assert {producer for producer in named if producer.startswith("job_")} <= registered


def _graph_shards(tmp_path: Path, specs) -> ShardSet:
    """Accepted-style ``graph`` shards: one per (scope, family) with the given coverage statuses."""
    run_root = tmp_path / "run"
    shards = []
    for scope, language, family, statuses in specs:
        shard_id = f"graph-{scope}-{family}"
        path = run_root / "data" / "indices" / GRAPH_INDEX / f"{shard_id}.sqlite"
        builder = IndexBuilder(path, name=GRAPH_INDEX, fingerprint="f" * 64, target_snapshot=SNAPSHOT,
                               shard_id=shard_id)
        for number, status in enumerate(statuses):
            builder.add_coverage(f"{scope}/{family}/{number}", status, None if status == "complete" else "fixture gap")
        shards.append({"name": GRAPH_INDEX, "shard_id": shard_id, "sha256": builder.build(),
                       "relative_path": path.relative_to(run_root).as_posix(),
                       "producer": {"job": matrix.GRAPH_JOB, "family": family, "language": language,
                                    "scope_id": scope}})
    return ShardSet(run_root, shards)


def test_code_graph_lane_is_complete_only_with_complete_accepted_graph_shards(tmp_path: Path) -> None:
    complete = [("cpp-main", "cpp", family.value, ("complete",)) for family in Family]
    partial = [("java-app", "java", family.value, ("complete", "partial") if family is Family.DATAFLOW_PATH
                else ("complete",)) for family in Family if family is not Family.RANGE_FACT]
    failed = [("py-app", "python", family.value, ("unavailable",)) for family in Family]
    shards = _graph_shards(tmp_path, [*complete, *partial, *failed])
    rows = {row["language"]: row["lanes"] for row in matrix.language_matrix(shards, {})}
    assert rows["c/c++"]["code_graph"]["state"] == "complete"
    assert set(rows["c/c++"]["code_graph"]["families"].values()) == {"complete"}
    java = rows["java/kotlin"]["code_graph"]
    assert java["state"] == "partial"
    assert java["families"]["dataflow_path"] == "partial" and java["families"]["range_fact"] == "unavailable"
    assert "dataflow_path" in java["basis"] and "range_fact" in java["basis"]
    python = rows["python"]["code_graph"]
    assert python["state"] == "unavailable" and "every fact family unavailable" in python["basis"]
    for lanes in rows.values():
        assert lanes["cpg_graph"]["state"] == "unavailable"
        assert set(lanes) == set(matrix.LANES)
    units = {row["build_unit_id"]: row["lanes"] for row in matrix.build_unit_matrix(shards)}
    assert units["cpp-main"]["code_graph"]["state"] == "complete"
    assert units["java-app"]["code_graph"]["state"] == "partial"
    assert units["py-app"]["code_graph"]["state"] == "unavailable"


def test_code_graph_lane_without_graph_shards_is_unavailable_with_basis(tmp_path: Path) -> None:
    # A graph shard with no coverage row is partial, and another job's graph-index shard is ignored.
    shards = _graph_shards(tmp_path, [("cpp-main", "cpp", family.value, ()) for family in Family])
    cell = matrix.language_matrix(shards, {})[0]["lanes"]["code_graph"]
    assert cell["state"] == "partial" and set(cell["families"].values()) == {"partial"}
    foreign = ShardSet(shards.run_root, [{**item, "producer": {**item["producer"], "job": "job_other"}}
                                         for item in shards.shards])
    assert matrix.language_matrix(foreign, {}) == []
    empty = matrix.graph_cell(foreign, (), matrix.GRAPH_UNAVAILABLE)
    assert empty["state"] == "unavailable" and empty["basis"] == matrix.GRAPH_UNAVAILABLE
    assert empty["shards"] == [] and set(empty["families"].values()) == {"unavailable"}


def test_graph_follow_up_rows_name_only_stage_three_and_planned_sets() -> None:
    from appsec_review.jobs.job_review_data_indexing import job as indexing_job

    assert tuple(name for name, _reason in indexing_job.GRAPH_FOLLOW_UP) == FOLLOW_UP_SETS
    without = indexing_job.graph_follow_up([{"language": "c/c++", "lanes": {"code_graph": {"state": "unavailable"}}}])
    assert [item["query_set"] for item in without] == list(FOLLOW_UP_SETS)
    assert all(item["status"] == "pending_follow_up" for item in without)
    assert "no language has accepted graph coverage" in without[0]["missing_prerequisite"]
    assert "graph_coverage" not in without[2]
    with_graph = indexing_job.graph_follow_up([{"language": "c/c++", "lanes": {"code_graph": {"state": "partial"}}}])
    assert with_graph[0]["graph_coverage"]["partial"] == ["c/c++"]
    assert "no language has accepted graph coverage" not in with_graph[0]["missing_prerequisite"]


def test_retired_graph_sets_are_schema_errors_not_unavailable_gaps() -> None:
    assert set(QUERY_SETS).isdisjoint(RETIRED_GRAPH_SETS) and set(products.FIRST_STAGE_SETS) <= set(QUERY_SETS)
    assert {"hotspot_context", "review_package"} <= set(QUERY_SETS)
    tool = next(item for item in TOOLS if item["name"] == "query_precomputed")
    assert tool["inputSchema"]["properties"]["query_set"]["enum"] == list(QUERY_SETS)
    catalog = json.loads((ROOT / "docs" / "schemas" / "retrieval-mcp-tools.json").read_text(encoding="utf-8"))
    assert "call_graph" not in json.dumps(catalog)
    core = RetrievalCore.__new__(RetrievalCore)
    for name in RETIRED_GRAPH_SETS:
        with pytest.raises(ValueError, match="invalid precomputed query set"):
            core.query_precomputed(query_set=name)


def test_input_matrix_names_the_graph_producer_and_resolves_planned_producers_once_registered() -> None:
    codeql = next(item for item in input_matrix.INPUT_SOURCES if item[0] == "codeql_sarif")
    assert codeql[1] == ("job_codeql_analysis", "job_code_graph_index")
    assert "query_code_graph" in codeql[4]
    joern = next(item for item in input_matrix.INPUT_SOURCES if item[0] == "joern_cpg")
    assert joern[2] == "artifact_only" and joern[3] == ()
    assert input_matrix.resolve_producer("planned:job_deployment_topology", set()) == \
        "planned:job_deployment_topology"
    assert input_matrix.resolve_producer("planned:job_deployment_topology", {"job_deployment_topology"}) == \
        "job_deployment_topology"
    registry = ["job_codeql_analysis", "job_code_graph_index"]
    jobs = [{"job_id": "job_codeql_analysis", "status": "accepted"},
            {"job_id": "job_code_graph_index", "status": "accepted"}]
    rows, discrepancies = input_matrix.reconcile(registry, jobs, [], {}, "job_review_data_indexing")
    assert not any("job_code_graph_index" in item for item in discrepancies)
    states = next(item for item in rows if item["source"] == "codeql_sarif")["producer_states"]
    assert [item["status"] for item in states] == ["accepted", "accepted"]
    rows, discrepancies = input_matrix.reconcile(
        ["job_codeql_analysis"], jobs[:1], [], {}, "job_review_data_indexing",
        disabled_jobs=["job_cpg_analysis"])
    assert all(item["source"] != "joern_cpg" for item in rows)
    assert not any("job_cpg_analysis" in item for item in discrepancies)


DOWNSTREAM = ("job_poc_generation", "job_remediation_planning", "job_remediation_validation",
              "job_dossier_publication", "job_final_publication_gate", "job_openvex_export",
              "job_final_report_publication", "job_detailed_finding_report")


def test_downstream_review_consumers_preserve_certified_completion_order() -> None:
    from appsec_review.jobs.job_inference_security_review.datasets import PLANNED_CONSUMER_JOBS, PLANNED_CONSUMERS
    from appsec_review.orchestration.topology import wave1_dependencies
    from appsec_review.runtime.registry import builtin_contracts, builtin_registry

    planned = {producer for _source, producers, *_ in input_matrix.INPUT_SOURCES for producer in producers
               if producer.startswith("planned:")}
    assert not {f"planned:{job}" for job in DOWNSTREAM} & planned
    named = {producer for _source, producers, *_ in input_matrix.INPUT_SOURCES for producer in producers}
    assert set(DOWNSTREAM) <= named
    assert PLANNED_CONSUMER_JOBS == tuple(
        job for job in DOWNSTREAM if job not in {"job_poc_generation", "job_dossier_publication", "job_detailed_finding_report"})
    projected = input_matrix.downstream_consumers()
    assert [consumer for consumer, _ in projected] == list(DOWNSTREAM)
    graph = wave1_dependencies(set(builtin_contracts()))
    pre_downstream = set(graph) - set(DOWNSTREAM)
    for index, (_consumer, producers) in enumerate(projected):
        earlier = {name for name, _ in projected[:index]}
        assert set(producers) <= pre_downstream | earlier
    assert all(item["status"] == "planned" and item["reads"] for item in PLANNED_CONSUMERS)
    # Remediation reads only confirmed findings (decision 4); never the verification backlog.
    reads = {item["job_id"]: set(item["reads"]) for item in PLANNED_CONSUMERS}
    assert "verification_backlog" not in reads["job_remediation_planning"] | reads["job_remediation_validation"]
    assert "remediation_intake" in reads["job_remediation_planning"]
    registered = set(builtin_registry().job_ids())
    assert set(DOWNSTREAM) <= registered
    rows, discrepancies = input_matrix.reconcile([], [], [], {}, "job_review_data_indexing")
    states = {item["source"]: item["producer_states"] for item in rows}
    assert states["remediation_plans"] == [{"producer": "job_remediation_planning", "status": "unregistered"}]
    assert states["publication_gate_decisions"] == [{"producer": "job_final_publication_gate", "status": "unregistered"}]
    rows, discrepancies = input_matrix.reconcile(registered, [], [], {}, "job_review_data_indexing")
    states = {item["source"]: item["producer_states"] for item in rows}
    for source, producer in (("remediation_plans", "job_remediation_planning"),
                             ("publication_gate_decisions", "job_final_publication_gate")):
        assert states[source] == [{"producer": producer, "status": "not_executed",
                                   "indexed_datasets": 0, "unavailable_datasets": 0}]
    assert {item["source"]: item["producer_states"][0]["status"] for item in rows}[
        "final_report_publications"] == "not_executed"
    assert not any(job in item for item in discrepancies for job in DOWNSTREAM)
    assert builtin_registry().build("job_final_report_publication").consumes == ("job_final_publication_gate",)
    assert input_matrix.resolve_producer("planned:job_final_publication_gate", {"job_final_publication_gate"}) == \
        "job_final_publication_gate"


def test_audit_accepts_graph_export_dataset_only_with_its_named_reason() -> None:
    pattern = ("data/codeql/scopes/*/exports/**",)
    declaration = artifact_only("graph_exports", "export", "codeql", "appsec-review/codeql-graph-export/1",
                                "Bounded raw CodeQL graph exports per scope.", artifacts=pattern,
                                reason="raw rows hold CodeQL internal ids; normalized facts are the graph index")
    assert declaration.disposition == "artifact_only" and declaration.reason
    for reason in (None, "", "  "):
        with pytest.raises(ValueError, match="named exception reason"):
            DatasetDeclaration("graph_exports", "export", "codeql", "appsec-review/codeql-graph-export/1",
                               "internal", "artifact_only", "Bounded raw CodeQL graph exports per scope.",
                               artifacts=pattern, query_route="query_dataset_inventory", reason=reason)


def test_model_recordings_written_by_a_parity_walk_are_claimed_not_unaccounted(tmp_path) -> None:
    from appsec_review.indexing.inventory import FileClaims, runtime_claims, scan_run_tree

    recording = tmp_path / "data" / "inference-recordings" / "job_dependency_intelligence" / "k.0000.json"
    recording.parent.mkdir(parents=True)
    recording.write_text("{}", encoding="utf-8")
    stray = tmp_path / "data" / "stray.bin"
    stray.write_bytes(b"x")

    tree = scan_run_tree(tmp_path, FileClaims(runtime_claims({})), max_files=100)

    assert tree.unaccounted == ["data/stray.bin"]
    assert any(key[2] == "model_recordings" for key in tree.groups)


def test_historical_attempt_scratch_and_debug_symbol_script_are_claimed_narrowly(tmp_path) -> None:
    from appsec_review.indexing.inventory import FileClaims, runtime_claims, scan_run_tree
    from appsec_review.runtime.datasets import dataset_contract
    from appsec_review.runtime.scope import supplied_run_path

    # 1. Container-mounted debug-symbol-export.py is classified as runtime-supplied only for its exact path.
    supplied_rel = (
        "data/jobs/job_debug_symbol_indexing/attempts/attempt_0001"
        "/steps/extract/tasks/clang_dwarf/provisioning/debug-symbol-export.py"
    )
    assert supplied_run_path(supplied_rel) is True
    assert supplied_run_path(
        "data/jobs/job_debug_symbol_indexing/attempts/attempt_0001"
        "/steps/extract/tasks/clang_dwarf/provisioning/other.py"
    ) is False

    # 2. Materialize all four Epoch-2 file shapes plus negative stray neighbors under historical attempts
    #    whose pinned claim.json carries an empty producer dataset_contract (historical contract check).
    for job_id, steps in (
        ("job_debug_symbol_indexing", ["extract"]),
        ("job_cpp_compiled_analysis", ["infer"]),
        ("job_dependency_intelligence", ["scorecards"]),
        ("job_code_graph_index", ["correlate"]),
    ):
        attempt = tmp_path / "data" / "jobs" / job_id / "attempts" / "attempt_0001"
        attempt.mkdir(parents=True, exist_ok=True)
        (attempt / "claim.json").write_text(
            json.dumps({
                "job_id": job_id,
                "attempt_id": "attempt_0001",
                "attempt_path": f"data/jobs/{job_id}/attempts/attempt_0001",
                "dataset_contract": dataset_contract(job_id, steps, ()),
            }),
            encoding="utf-8",
        )

    claimed_paths = [
        supplied_rel,
        "data/jobs/job_cpp_compiled_analysis/attempts/attempt_0001/steps/infer/tasks/projects/build-unit-abc-infer-stderr.bin",
        "data/jobs/job_cpp_compiled_analysis/attempts/attempt_0001/steps/infer/tasks/projects/logs/build-unit-abc-infer-stderr.bin",
        "data/jobs/job_dependency_intelligence/attempts/attempt_0001/steps/scorecards/tasks/fetch/scorecard-cache/blobs/aa.json",
        "data/jobs/job_dependency_intelligence/attempts/attempt_0001/steps/scorecards/tasks/fetch/scorecard-cache/entries/bb.json",
        "data/jobs/job_dependency_intelligence/attempts/attempt_0001/steps/scorecards/tasks/fetch/scorecard-cache/locks/cc.lock",
        "data/code-graph/attempts/attempt_0001/scopes/codeql-unit-1/indices/graph-codeql-unit-1-call_site/deadbeef.sqlite",
    ]
    unclaimed_paths = [
        "data/jobs/job_debug_symbol_indexing/attempts/attempt_0001/steps/extract/tasks/clang_dwarf/provisioning/other.py",
        "data/jobs/job_cpp_compiled_analysis/attempts/attempt_0001/steps/infer/tasks/projects/unexpected.bin",
        "data/jobs/job_dependency_intelligence/attempts/attempt_0001/steps/scorecards/tasks/fetch/unexpected.json",
        "data/code-graph/attempts/attempt_0001/scopes/codeql-unit-1/unexpected.sqlite",
    ]
    for rel in [*claimed_paths, *unclaimed_paths]:
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"payload")

    claims = FileClaims(runtime_claims({
        "job_debug_symbol_indexing": ["extract"],
        "job_cpp_compiled_analysis": ["infer"],
        "job_dependency_intelligence": ["scorecards"],
        "job_code_graph_index": ["correlate"],
    }))
    tree = scan_run_tree(tmp_path, claims, max_files=200)

    assert tree.claim_errors == []
    assert tree.unaccounted == sorted(unclaimed_paths)


def test_config_snapshot_consumers_resolve_operational_revision(tmp_path: Path) -> None:
    from appsec_review.config.loader import load_config
    from appsec_review.graph.settings import run_configuration, run_graph_settings
    from appsec_review.jobs.job_review_data_indexing.job import _resolved_document, _resolved_steps
    from appsec_review.jobs.job_third_party_data_sync.steps.grype_db_sync.feed import (
        consumer_settings as grype_consumer_settings,
    )
    from appsec_review.runtime.configuration import (
        configurations_compatible,
        persist_configuration_revision,
    )
    from appsec_review.runtime.runner import JobRunner
    from appsec_review.threat_model.index_view import IndexEvidenceView

    repo_root = Path(__file__).resolve().parents[1]
    base_bytes = (repo_root / "appsec-review.toml").read_text(encoding="utf-8")
    base_cfg_path = tmp_path / "base.toml"
    base_cfg_path.write_text(base_bytes, encoding="utf-8")
    base_cfg = load_config(base_cfg_path)
    run_root = tmp_path / "runs" / "run-rev"
    JobRunner(base_cfg)._bind_configuration(run_root)

    # Operational timeout + graph revision persisted under data/configuration/revisions/<sha>
    tuned_text = base_bytes.replace("export_timeout_seconds = 1800", "export_timeout_seconds = 2400", 1)
    assert tuned_text != base_bytes
    tuned_cfg_path = tmp_path / "tuned.toml"
    tuned_cfg_path.write_text(tuned_text, encoding="utf-8")
    tuned_cfg = load_config(tuned_cfg_path)
    rev_sha = tuned_cfg.resolved_sha256
    assert rev_sha != base_cfg.resolved_sha256
    persist_configuration_revision(tuned_cfg, run_root)

    base_doc = run_configuration(run_root)
    rev_doc_loaded = run_configuration(run_root, rev_sha)
    assert base_doc is not None and rev_doc_loaded is not None
    assert configurations_compatible(run_root, base_cfg.resolved_sha256, rev_sha)

    # Base fallback vs operational revision resolution
    assert run_graph_settings(run_root).export_timeout_seconds == 1800
    assert run_graph_settings(run_root, rev_sha).export_timeout_seconds == 2400

    rev_doc = _resolved_document(run_root, rev_sha)
    assert rev_doc["jobs"]["job_code_graph_index"]["settings"]["graph"]["export_timeout_seconds"] == 2400
    assert "job_code_graph_index" in _resolved_steps(run_root, expected_sha256=rev_sha)

    grype_settings = grype_consumer_settings(repo_root, run_root, resolved_config_sha256=rev_sha)
    assert grype_settings is not None

    view = IndexEvidenceView(run_root, resolved_config_sha256=rev_sha)
    assert view._disabled("job_code_graph_index") is False


def test_cve_bin_tool_staged_databases_claimed_narrowly_under_pinned_attempt_contract(tmp_path: Path) -> None:
    from appsec_review.indexing.inventory import Claim, FileClaims, runtime_claims, scan_run_tree
    from appsec_review.jobs.job_artifact_security_analysis.datasets import (
        CONTRACT as ASA_CONTRACT,
        DATASETS as ASA_DATASETS,
    )
    from appsec_review.runtime.datasets import RUNTIME_SHARED_NAMESPACES, dataset_contract

    job_id = "job_artifact_security_analysis"
    steps = ["acceptance", "analyze", "index", "load"]
    pinned_contract = dataset_contract(job_id, steps, ASA_DATASETS, job_contract=ASA_CONTRACT.document())
    assert pinned_contract["sha256"] == "808d0302493e513b73155e497659714c06feadeb67dcb8827a50b6645e834534"

    run_id = "2026-11-28-0002"
    attempt_rel = f"data/jobs/{job_id}/attempts/attempt_0001"
    attempt = tmp_path / attempt_rel
    attempt.mkdir(parents=True, exist_ok=True)
    (attempt / "claim.json").write_text(
        json.dumps({
            "run_id": run_id,
            "job_id": job_id,
            "attempt_id": "attempt_0001",
            "attempt_path": attempt_rel,
            "source_fingerprint": SNAPSHOT,
            "dataset_contract": pinned_contract,
        }),
        encoding="utf-8",
    )

    staged_paths = [
        f"{attempt_rel}/steps/analyze/tasks/cve_bin_tool/cve-bin-tool-databases/4eb8ef59496717a9/dbf25f957e7442bdb2bbf110dc08faaf/version_map.db",
        f"{attempt_rel}/steps/analyze/tasks/cve_bin_tool/cve-bin-tool-databases/c0a5a59829dd2853/8379587c9b6644fbb06b75c2e6404232/version_map.db",
    ]
    unclaimed_paths = [
        f"{attempt_rel}/steps/analyze/tasks/cve_bin_tool/unexpected.db",
        f"{attempt_rel}/steps/analyze/tasks/cve_bin_tool/cve-bin-tool-databases/unexpected.txt",
        f"{attempt_rel}/steps/analyze/tasks/cve_bin_tool/cve-bin-tool-databases/4eb8ef59496717a9/dbf25f957e7442bdb2bbf110dc08faaf/other.db",
        f"{attempt_rel}/steps/analyze/tasks/cve_bin_tool/cve-bin-tool-databases/4eb8ef59496717a9/dbf25f957e7442bdb2bbf110dc08faaf/nested/version_map.db",
        f"{attempt_rel}/steps/analyze/tasks/blint/cve-bin-tool-databases/4eb8ef59496717a9/dbf25f957e7442bdb2bbf110dc08faaf/version_map.db",
    ]
    for rel in [*staged_paths, *unclaimed_paths]:
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"sqlite-staged")

    claims = FileClaims([
        *runtime_claims({job_id: steps}, shared_namespaces=RUNTIME_SHARED_NAMESPACES),
        *(Claim(job_id, item.step, item.output_kind, item) for item in ASA_DATASETS),
    ])
    tree = scan_run_tree(tmp_path, claims, max_files=200, run_id=run_id, target_snapshot=SNAPSHOT)

    assert tree.claim_errors == []
    assert tree.attempts[(job_id, "attempt_0001")]["contract_basis"] == "pinned_attempt_contract"
    assert tree.attempts[(job_id, "attempt_0001")]["dataset_contract_sha256"] == pinned_contract["sha256"]
    assert tree.groups[(job_id, "analyze", "cve_bin_tool_staged_databases")].count == 2
    assert tree.unaccounted_count == len(unclaimed_paths)
    assert tree.unaccounted == sorted(unclaimed_paths)


@pytest.mark.parametrize("staged", (False, True), ids=("unemitted", "staged"))
def test_build_inventory_audits_cve_bin_tool_staged_databases_under_pinned_contract(
    tmp_path: Path, staged: bool
) -> None:
    from appsec_review.jobs.job_artifact_security_analysis.datasets import (
        CONTRACT as ASA_CONTRACT,
        DATASETS as ASA_DATASETS,
    )
    from appsec_review.runtime.datasets import dataset_contract

    job_id = "job_artifact_security_analysis"
    steps = ["acceptance", "analyze", "index", "load"]
    run_id = "2026-11-28-0002"
    run_root = tmp_path / run_id
    attempt_rel = f"data/jobs/{job_id}/attempts/attempt_0001"
    attempt = run_root / attempt_rel
    attempt.mkdir(parents=True, exist_ok=True)
    pinned_contract = dataset_contract(job_id, steps, ASA_DATASETS, job_contract=ASA_CONTRACT.document())
    (attempt / "claim.json").write_text(
        json.dumps({
            "run_id": run_id,
            "job_id": job_id,
            "attempt_id": "attempt_0001",
            "attempt_path": attempt_rel,
            "source_fingerprint": SNAPSHOT,
            "dataset_contract": pinned_contract,
        }),
        encoding="utf-8",
    )
    handoff_path = attempt / "handoff.json"
    handoff_doc = {
        "run_id": run_id,
        "job_id": job_id,
        "attempt_id": "attempt_0001",
        "completion_status": "SUCCEEDED",
        "source_fingerprint": SNAPSHOT,
        "artifacts": [],
    }
    handoff_path.write_text(json.dumps(handoff_doc), encoding="utf-8")
    handoff = AcceptedHandoff(job_id, handoff_doc, file_sha256(handoff_path), f"{attempt_rel}/handoff.json")

    if staged:
        for token, inv in (
            ("4eb8ef59496717a9", "dbf25f957e7442bdb2bbf110dc08faaf"),
            ("c0a5a59829dd2853", "8379587c9b6644fbb06b75c2e6404232"),
        ):
            db_path = (
                attempt / "steps" / "analyze" / "tasks" / "cve_bin_tool"
                / "cve-bin-tool-databases" / token / inv / "version_map.db"
            )
            db_path.parent.mkdir(parents=True, exist_ok=True)
            db_path.write_bytes(b"sqlite-staged")

    inputs = inventory.InventoryInputs(
        run_root=run_root,
        run_id=run_id,
        target_snapshot=SNAPSHOT,
        job_steps={job_id: steps},
        declarations={job_id: ASA_DATASETS},
        consumes={job_id: ()},
        handoffs={job_id: handoff},
        unit_statuses={job_id: {"analyze.cve_bin_tool": "SUCCEEDED"}},
        shards=(),
    )
    result = inventory.build_inventory(inputs)

    assert result["audit"]["status"] == "PASSED", result["audit"]["violations"]
    assert len(result["audit"]["violations"]) == 0
    assert result["run_tree"]["unaccounted_count"] == 0
    row = next(
        item for item in result["rows"]
        if item["job_id"] == job_id and item["output_kind"] == "cve_bin_tool_staged_databases"
    )
    assert row["step"] == "analyze"
    assert row["family"] == "execution_receipts"
    assert row["dataset_schema"] == "appsec-review/container-execution/1"
    assert row["sensitivity"] == "sensitive"
    assert row["declared_disposition"] == "protected"
    assert row["exception_reason"]
    assert row["index"] is None
    if staged:
        assert row["disposition"] == "protected"
        assert row["artifacts"]["file_count"] == 2
        assert row["coverage"]["state"] == "complete"
        owned = next(
            item for item in result["file_ownership"]
            if item["job_id"] == job_id and item["output_kind"] == "cve_bin_tool_staged_databases"
        )
        assert owned["contract_basis"] == "pinned_attempt_contract"
        assert owned["dataset_contract_sha256"] == pinned_contract["sha256"]
        assert owned["file_count"] == 2

        stray_rel = f"{attempt_rel}/steps/analyze/tasks/cve_bin_tool/cve-bin-tool-databases/unexpected.txt"
        stray = run_root / stray_rel
        stray.parent.mkdir(parents=True, exist_ok=True)
        stray.write_text("stray", encoding="utf-8")
        failed = inventory.build_inventory(inputs)
        assert failed["audit"]["status"] == "FAILED"
        assert failed["run_tree"]["unaccounted_count"] == 1
        assert [item["subject"] for item in failed["audit"]["violations"]] == [stray_rel]
    else:
        assert row["disposition"] == "unavailable"
        assert row["artifacts"] is None
        assert row["coverage"]["state"] == "unavailable"
        assert row["coverage"]["status_class"] == "not_emitted"
