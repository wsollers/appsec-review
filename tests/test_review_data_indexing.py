"""First indexing batch: Artifact dataset inventory/audit, SAST lead menus, build facts, metric vectors,
stage-1 products, cross-domain links, MCP routes and offline FTS image validation."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tomllib

import pytest

from tests.container_fixture import copy_containers
from tests.handoff_fixture import _normalize_configuration_manifest
from appsec_review import private_index
from appsec_review.graph.contract import GRAPH_INDEX, Family
from appsec_review.indexing import fts_worker, input_matrix, inventory, matrix, products
from appsec_review.indexing.build_facts import classify_command, classify_environment
from appsec_review.indexing.store import ShardSet
from appsec_review.jobs.artifacts import ARTIFACTS_BY_JOB
from appsec_review.mcp.schema import TOOLS
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RetrievalCore,
)
from appsec_review.retrieval.observations import normalize_reported_severity
from appsec_review.retrieval.precomputed import QUERY_SETS, RETIRED_GRAPH_SETS
from appsec_review.runtime.artifacts import (
    Artifact,
    flip_current_symlink,
    next_attempt_dir,
    write_instance_status,
)
from appsec_review.storage import atomic_json, file_sha256


ROOT = Path(__file__).resolve().parents[1]
FOLLOW_UP_SETS = ("hotspot_context", "review_package", "redacted_secret_exposure", "contract_enforcement",
                  "deployment_exposure", "test_intent")
TOOL = ROOT / "containers" / "tools" / "sqlite-fts" / "sqlite_fts.py"
SNAPSHOT = "target-sha256:" + "7" * 64
DOWNSTREAM = ("job_source_only_judgment", "job_lean_finding_verification", "job_lean_claim_intake",
              "job_lean_proposition_freeze", "job_lean_statement_check", "job_lean_fact_proof", "job_lean_determination",
              "job_lean_round_record", "job_poc_generation",
              "job_remediation_planning", "job_remediation_validation", "job_dossier_publication", "job_final_publication_gate",
              "job_openvex_export", "job_final_report_publication", "job_detailed_finding_report",
              "job_results_repository_push")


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
        database.execute("INSERT INTO package VALUES (?, ?, ?)", ("GHSA-widget", "Maven", "org.widget:widget"))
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

    published, problem = products.published_maven_packages(context)
    assert problem is None
    assert published("org.widget:widget") == "listed as a published package by GHSA-widget in OSV snapshot osv-fixture"
    assert published("widget") is None      # an npm package of that name is no Maven package
    assert "osv" in products.product_rule("scanner_correlation").feeds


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
    section = document.split("### Input-source and retrieval matrix", 1)[1].split("\n\n")
    table = next(part for part in section if part.lstrip().startswith("| Input source"))
    rows = [line for line in table.splitlines() if line.startswith("| ") and not line.startswith("| Input source")
            and not line.startswith("|---") and not any(f"`{job}`" in line for job in private_index.PRIVATE_JOBS)]
    club_rows = sum(1 for item in input_matrix.INPUT_SOURCES if item[1] == ('job_independent_review_club',))
    assert len(rows) in {len(input_matrix.INPUT_SOURCES), len(input_matrix.INPUT_SOURCES) - club_rows}
    from appsec_review.runtime.registry import builtin_registry
    registered = set(builtin_registry().job_ids())
    named = {input_matrix.resolve_producer(producer, registered)
             for _source, producers, *_ in input_matrix.INPUT_SOURCES for producer in producers}
    assert input_matrix.INTERNAL_PRODUCERS == frozenset({"job_build_iteration"})
    assert registered - input_matrix.INTERNAL_PRODUCERS - private_index.PRIVATE_JOBS - {
        "job_review_data_indexing", "job_review_package_assembly", "job_document_issue_analysis"} <= named
    assert {producer for producer in named if producer.startswith("job_")} <= registered


def test_the_index_expects_input_only_from_jobs_that_finish_before_it() -> None:
    from appsec_review.orchestration.topology import upstream_closure, wave1_dependencies
    from appsec_review.runtime.registry import builtin_registry
    graph = wave1_dependencies(set(builtin_registry().job_ids()))
    assert graph is not None
    before = upstream_closure("job_review_data_indexing", graph, set(graph))
    after = {name for name, _ in input_matrix.downstream_consumers("job_review_data_indexing")}
    beside = set(graph) - set(before) - after - {"job_review_data_indexing"}
    assert beside <= input_matrix.ASYNC_NON_INDEXED_JOBS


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
    _, cql_attempt = next_attempt_dir(run_root / "jobs" / "job_codeql_analysis" / "default")
    atomic_json(cql_attempt / "out/codeql_plan_and_summary/scopes.json", {"scopes": []})
    write_instance_status(
        cql_attempt, run_id="run", job_id="job_codeql_analysis", instance="default",
        attempt_id=cql_attempt.name, terminal_status="SUCCEEDED", source_fingerprint=SNAPSHOT, started_at="2026-01-01T00:00:00Z", completed_at="2026-01-01T00:00:01Z", duration_ms=1000,
    )
    flip_current_symlink(cql_attempt.parent, cql_attempt.name)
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
    _normalize_configuration_manifest(run_root)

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



def test_collection_completion_requires_a_matching_sealed_catalog(tmp_path: Path) -> None:
    from appsec_review.config.collection import PUBLICATION_JOB
    from appsec_review.jobs.artifacts import DATASET_AUDIT_REPORT, REVIEW_INDEX_MANIFEST
    from appsec_review.reporting.collection import collection_result

    root = tmp_path / "run"
    instance = root / "jobs" / PUBLICATION_JOB / "default"
    instance.mkdir(parents=True)
    aid, attempt = next_attempt_dir(instance)
    outputs = {}
    for spec, filename, unit, field in (
        (REVIEW_INDEX_MANIFEST, "index-manifest.json", "publish.inventory_index", "index_manifest"),
        (DATASET_AUDIT_REPORT, "inventory.json", "audit.inventory", "artifact"),
    ):
        path = attempt / "out" / spec.name / filename
        atomic_json(path, {"run_id": root.name, "target_snapshot": SNAPSHOT})
        path.chmod(0o444)
        outputs[unit] = {field: {"path": path.relative_to(root).as_posix(), "sha256": file_sha256(path)}}
    outputs["audit.inventory"].update(audit_status="PASSED", row_count=2)
    atomic_json(attempt / "result.json", {"outputs": outputs})
    write_instance_status(attempt, run_id=root.name, job_id=PUBLICATION_JOB, instance="default", attempt_id=aid,
                          terminal_status="COMPLETED_WITH_GAPS", source_fingerprint=SNAPSHOT,
                          resolved_config_sha256="config", started_at="start", completed_at="end", duration_ms=1)
    flip_current_symlink(instance, aid)
    receipt = collection_result(root, aid, "config")
    assert receipt["review_performed"] is False and receipt["inventory_rows"] == 2
    assert receipt["catalog"] == outputs["publish.inventory_index"]["index_manifest"]
    with pytest.raises(ValueError, match="no accepted catalog"):
        collection_result(root, aid, "other")
    catalog = root / receipt["catalog"]["path"]
    catalog.chmod(0o644)
    catalog.write_bytes(b"{}")
    catalog.chmod(0o444)
    with pytest.raises(ValueError, match="disagrees"):
        collection_result(root, aid, "config")


def test_inventory_audits_shard_producer_and_counts(tmp_path: Path) -> None:
    run_root = tmp_path / "run"
    shard_path = run_root / "jobs/job_target_catalog/default/attempt_0001/out/source_index/s.sqlite"
    builder = IndexBuilder(shard_path, name="source", fingerprint="f" * 64, target_snapshot=SNAPSHOT, shard_id="s1")
    builder.add_coverage("s1", "complete")
    sha = builder.build()
    unknown = {
        "name": "source", "shard_id": "s1", "schema": "appsec-review/retrieval-index/2",
        "sha256": sha, "fingerprint": "f" * 64,
        "relative_path": shard_path.relative_to(run_root).as_posix(),
        "producer": {"job": "job_unregistered"},
    }
    res = inventory.build_inventory(inventory.InventoryInputs(
        run_root=run_root, run_id="run", target_snapshot=SNAPSHOT,
        job_steps={"job_target_catalog": ["index"]}, artifacts={"job_target_catalog": ()}, shards=[unknown],
    ))
    assert "shard_without_registered_producer" in {v["code"] for v in res["audit"]["violations"]}
    shard_path.chmod(0o644)
    with sqlite3.connect(shard_path) as conn:
        conn.execute("UPDATE metadata SET value = '{\"source_file\": 99}' WHERE key = 'entity_kind_counts'")
        conn.commit()
    known = {**unknown, "sha256": file_sha256(shard_path), "producer": {"job": "job_target_catalog"}}
    res2 = inventory.build_inventory(inventory.InventoryInputs(
        run_root=run_root, run_id="run", target_snapshot=SNAPSHOT,
        job_steps={"job_target_catalog": ["index"]}, artifacts={"job_target_catalog": ()}, shards=[known],
    ))
    assert "shard_counts_disagree" in {v["code"] for v in res2["audit"]["violations"]}


def test_inventory_records_completed_immutable_artifacts_and_flags_missing_required(tmp_path: Path) -> None:
    run_id = "2026-10-10-0001"
    run_root = tmp_path / run_id
    job_id = "job_evidence_collection"
    req_art = Artifact(job=job_id, name="evidence_manifest", kind="json", schema=ARTIFACTS_BY_JOB['job_evidence_collection'][0].schema)
    opt_art = Artifact(job=job_id, name="optional_osv", kind="json", schema="appsec-review/osv/1", optional=True)
    _, attempt_dir = next_attempt_dir(run_root / "jobs" / job_id / "default")
    write_instance_status(
        attempt_dir, run_id=run_id, job_id=job_id, instance="default",
        attempt_id=attempt_dir.name, terminal_status="SUCCEEDED", source_fingerprint=SNAPSHOT, started_at="2026-01-01T00:00:00Z", completed_at="2026-01-01T00:00:01Z", duration_ms=1000,
    )
    flip_current_symlink(attempt_dir.parent, attempt_dir.name)
    missing = inventory.build_inventory(inventory.InventoryInputs(
        run_root=run_root, run_id=run_id, target_snapshot=SNAPSHOT,
        job_steps={job_id: ["publish"]}, artifacts={job_id: (req_art, opt_art)},
    ))
    assert {v["code"] for v in missing["audit"]["violations"]} == {"missing_required_output"}
    atomic_json(attempt_dir / "out" / req_art.name / "manifest.json", {"schema": req_art.schema, "items": []})
    passed = inventory.build_inventory(inventory.InventoryInputs(
        run_root=run_root, run_id=run_id, target_snapshot=SNAPSHOT,
        job_steps={job_id: ["publish"]}, artifacts={job_id: (req_art, opt_art)},
    ))
    assert passed["audit"]["status"] == "PASSED"
    assert passed["run_tree"]["audit_scope"] == "immutable_artifact_directories"
    rows = {r["output_kind"]: r for r in passed["rows"]}
    assert rows[req_art.name]["disposition"] == "artifact_only"
    assert rows[opt_art.name]["disposition"] == "unavailable"


def test_inventory_reports_shard_conflicts_repairs_and_upstream_warnings(tmp_path: Path) -> None:
    run_id = "2026-10-10-0002"
    run_root = tmp_path / run_id
    _, attempt_dir = next_attempt_dir(run_root / "jobs" / "job_consumer" / "default")
    atomic_json(attempt_dir / "out/report/report.json", {"ok": True})
    write_instance_status(
        attempt_dir, run_id=run_id, job_id="job_consumer", instance="default",
        attempt_id=attempt_dir.name, terminal_status="SUCCEEDED", source_fingerprint=SNAPSHOT, started_at="2026-01-01T00:00:00Z", completed_at="2026-01-01T00:00:01Z", duration_ms=1000,
    )
    flip_current_symlink(attempt_dir.parent, attempt_dir.name)
    art = Artifact(job="job_consumer", name="report", kind="json", schema="appsec-review/test/1")
    result = inventory.build_inventory(inventory.InventoryInputs(
        run_root=run_root, run_id=run_id, target_snapshot=SNAPSHOT,
        job_steps={"job_producer": ["index"], "job_consumer": ["publish"]},
        consumes={"job_consumer": ["job_producer"]},
        artifacts={"job_producer": (), "job_consumer": (art,)},
        restored_shards=[{"name": "observations", "shard_id": "semgrep", "producer": {"job": "job_producer"}}],
        shard_conflicts=["observations/semgrep"],
    ))
    assert {v["code"] for v in result["audit"]["violations"]} == {"shard_conflict"}
    assert {w["code"] for w in result["audit"]["warnings"]} == {"upstream_not_run"}
    assert {r["code"] for r in result["audit"]["repairs"]} == {"restored_dropped_shard"}


def test_downstream_review_consumers_preserve_certified_completion_order() -> None:
    from appsec_review.orchestration.topology import wave1_dependencies
    from appsec_review.private_index import PRIVATE_JOBS
    from appsec_review.runtime.registry import builtin_jobs, builtin_registry

    planned = {producer for _source, producers, *_ in input_matrix.INPUT_SOURCES for producer in producers
               if producer.startswith("planned:")}
    assert not {f"planned:{job}" for job in DOWNSTREAM} & planned
    named = {producer for _source, producers, *_ in input_matrix.INPUT_SOURCES for producer in producers}
    assert set(DOWNSTREAM) <= named
    # The matrix is review evidence, so it leaves out the index that reviewers must not learn of.
    assert not PRIVATE_JOBS & named
    projected = [item for item in input_matrix.downstream_consumers() if item[0] not in PRIVATE_JOBS]
    assert [consumer for consumer, _ in projected] == list(DOWNSTREAM)
    graph = wave1_dependencies(set(builtin_jobs()))
    pre_downstream = set(graph) - set(DOWNSTREAM)
    for index, (_consumer, producers) in enumerate(projected):
        earlier = {name for name, _ in projected[:index]}
        assert set(producers) <= pre_downstream | earlier
    reg = builtin_registry()
    registered = set(reg.job_ids())
    assert set(DOWNSTREAM) <= registered
    assert "verification_backlog" not in {a.name for a in reg.build("job_remediation_planning").consumes}
    rows, discrepancies = input_matrix.reconcile(registered, [], [], {}, "job_review_data_indexing")
    assert not any(job in item for item in discrepancies for job in DOWNSTREAM)
    assert {a.job for a in reg.build("job_final_report_publication").consumes} >= {"job_final_publication_gate"}
