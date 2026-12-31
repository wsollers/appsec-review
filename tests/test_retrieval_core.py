from __future__ import annotations

from appsec_review.retrieval import core as core_mod

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import threading

import pytest

from tests.handoff_fixture import write_fixture_handoff
from appsec_review.mcp import RetrievalMcpAdapter, TOOLS
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind,
    RelationRecord, RetrievalCore, RetrievalLimits, SourceLocation, index_fingerprint,
    sanitize_producer_data, write_manifest,
)
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.retrieval.precomputed import FACT_SCHEMA
from appsec_review.retrieval.core import materialize_attempt_input_manifest


RUN_ID = "2026-10-08-0001"


def _fixture(tmp_path: Path, *, duplicate_symbol=False) -> tuple[Path, dict[str, str]]:
    runs = tmp_path / "runs"
    run_root = runs / RUN_ID
    (run_root / "data" / "jobs" / "fixture" / "attempts" / "attempt_0001").mkdir(parents=True)
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    source = target / "src" / "auth.c"
    source.write_text("int authenticate(char *token) {\n  return token != 0;\n}\n", encoding="utf-8")
    source_sha = file_sha256(source)
    snapshot = "target-sha256:" + "1" * 64

    ids = {
        "file": LogicalIdentity.derive(EntityKind.SOURCE_FILE, snapshot,
                                       {"path": "src/auth.c", "sha256": source_sha}).value,
        "symbol": LogicalIdentity.derive(EntityKind.SYMBOL, snapshot,
                                         {"path": "src/auth.c", "name": "authenticate"}).value,
        "ast": LogicalIdentity.derive(EntityKind.AST_NODE, snapshot, {"native": "function:1"}).value,
        "compile": LogicalIdentity.derive(EntityKind.COMPILE_UNIT, snapshot, {"native": "cc:1"}).value,
        "object": LogicalIdentity.derive(EntityKind.OBJECT_FILE, snapshot, {"native": "auth.o"}).value,
        "executable": LogicalIdentity.derive(EntityKind.EXECUTABLE, snapshot, {"native": "server"}).value,
        "observation": LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, snapshot, {"native": "semgrep:1"}).value,
        "codeql": LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, snapshot, {"native": "codeql:1"}).value,
        "artifact": LogicalIdentity.derive(EntityKind.EVIDENCE_ARTIFACT, snapshot, {"native": "sarif:1"}).value,
        "fact": LogicalIdentity.derive(EntityKind.IR_ENTITY, snapshot, {"native": "nonnull:1"}).value,
        "priority": LogicalIdentity.derive(EntityKind.PRIORITY_ITEM, snapshot, {"native": "auth-priority"}).value,
        "precomputed": LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, snapshot,
                                                {"set": "symbol_links", "native": "auth-links"}).value,
    }
    location = SourceLocation(snapshot, "src/auth.c", source_sha, 0, source.stat().st_size, 1, 3, 1, 1,
                              {"native": "src/auth.c:1"}, "fixture-exact", 1.0)
    index_values: list[IndexIdentity] = []

    def build(name: str, entities: list[EntityRecord], relations: list[RelationRecord],
              gap: str | None = None, shard_id: str = "default", query_set: str | None = None, job: str | None = None):
        fingerprint = index_fingerprint(
            name=name, target_snapshot=snapshot, producer_artifacts=[{"sha256": "a" * 64}],
            tool_identity={"tool": "fixture", "name": name}, parser_identity="fixture-parser/1",
            normalizer_identity="fixture-normalizer/1", mapping_identity="fixture-mapping/1",
        )
        path = run_root / "data" / "indices" / name / shard_id / f"{fingerprint}.sqlite"
        builder = IndexBuilder(path, name=name, fingerprint=fingerprint, target_snapshot=snapshot,
                               shard_id=shard_id)
        for entity in entities:
            builder.add_entity(entity)
        for relation in relations:
            builder.add_relation(relation)
        builder.add_coverage(query_set or name, "partial" if gap else "complete", gap)
        sha = builder.build()
        index_values.append(IndexIdentity(name, "appsec-review/retrieval-index/2", sha, fingerprint,
                                          path.relative_to(run_root).as_posix(),
                                          {"fixture": name, **({"query_set": query_set} if query_set else {}),
                                           **({"job": job} if job else {})},
                                          (gap,) if gap else (), shard_id))

    build("source", [EntityRecord(LogicalIdentity.parse(ids["file"]), "src/auth.c", "src/auth.c",
                                  source.read_text(encoding="utf-8"), {"language": "C"}, location)], [])
    build("analysis", [
        EntityRecord(LogicalIdentity.parse(ids["symbol"]), "authenticate", "authenticate",
                     "function authenticate validates a token", {"role": "definition"}, location),
        EntityRecord(LogicalIdentity.parse(ids["ast"]), "function:1", "function_definition",
                     "authenticate AST", {"node_type": "function_definition"}, location),
        EntityRecord(LogicalIdentity.parse(ids["fact"]), "nonnull:1", "nonnull data-flow fact",
                     "token checked nonnull", {"fact": "nonnull"}, location),
    ], [
        RelationRecord(RelationKind.DEFINES, ids["ast"], ids["symbol"], True, 1.0),
        RelationRecord(RelationKind.REFERENCES, ids["fact"], ids["symbol"], False, 0.6,
                       "debug mapping yielded two same-name candidates"),
    ])
    if duplicate_symbol:
        from appsec_review.retrieval.syntax_contract import SCHEMA
        build("analysis", [EntityRecord(LogicalIdentity.parse(ids["symbol"]), "other", "copy", "copy", {}),
                           EntityRecord(LogicalIdentity.parse(ids["ast"]), "typed", "typed", "", {
                               "syntax": {"schema": SCHEMA, "source_identity": ids["file"]}}, location)],
              [], "duplicate scope is partial", shard_id="z-copy", job="job_tree_sitter_ast")
    build("build", [
        EntityRecord(LogicalIdentity.parse(ids["compile"]), "cc:1", "compile auth.c", "cc -c auth.c", {}),
        EntityRecord(LogicalIdentity.parse(ids["object"]), "auth.o", "auth.o", "object auth", {}),
        EntityRecord(LogicalIdentity.parse(ids["executable"]), "server", "server", "linked server", {}),
    ], [
        RelationRecord(RelationKind.COMPILES_TO, ids["compile"], ids["object"], True, 1.0),
        RelationRecord(RelationKind.LINKS_INTO, ids["object"], ids["executable"], True, 1.0),
    ], "link map was unavailable")
    build("observations", [
        EntityRecord(LogicalIdentity.parse(ids["observation"]), "semgrep:1", "token-check",
                     "verysecretsearch token validation observation", {"rule": "token-check"}, location),
        EntityRecord(LogicalIdentity.parse(ids["artifact"]), "sarif:1", "semgrep SARIF",
                     "semgrep result artifact", {"sha256": "b" * 64}),
    ], [
        RelationRecord(RelationKind.OBSERVED_AT, ids["observation"], ids["file"], True, 1.0),
        RelationRecord(RelationKind.DERIVED_FROM, ids["observation"], ids["artifact"], True, 1.0),
        RelationRecord(RelationKind.SUPPORTS, ids["observation"], ids["fact"], True, 0.95),
    ], shard_id="semgrep")
    build("observations", [], [], "gitleaks scanner was unavailable", shard_id="gitleaks")
    build("observations", [
        EntityRecord(LogicalIdentity.parse(ids["codeql"]), "codeql:1", "cpp/unsafe-strcat",
                     "unsafe string concatenation", {
                         "producer": "codeql", "language": "cpp", "source_languages": ["C", "C++"],
                         "scope_id": "cpp-native-main", "build_unit_id": "native-main",
                         "rule_id": "cpp/unsafe-strcat", "producer_level": "error",
                     }, location),
    ], [], shard_id="codeql-cpp-cpp-native-main")
    build("priority", [
        EntityRecord(LogicalIdentity.parse(ids["priority"]), "file:src/auth.c", "src/auth.c",
                     "review priority auth", {"scope": "file", "path": "src/auth.c", "rank": 1,
                                               "score": 81.5, "features": {"history_hotspot": 70}}, location),
    ], [])
    build("precomputed", [
        EntityRecord(LogicalIdentity.parse(ids["precomputed"]), "symbol_links:authenticate",
                     "authenticate symbol links", "precomputed symbol links for authenticate",
                     {"schema": FACT_SCHEMA, "query_set": "symbol_links", "subject_identity": ids["symbol"],
                      "subject_path": "src/auth.c", "result": {"calls_out": 0}, "basis": "fixture"}, location),
    ], [], shard_id="symbol-links-fixture", query_set="symbol_links")

    manifest_path = run_root / "data" / "indices" / "manifests" / "fixture.json"
    write_manifest(manifest_path, run_id=RUN_ID, target_snapshot=snapshot, target_root=target, indexes=index_values)
    manifest_artifact = {"path": manifest_path.relative_to(run_root).as_posix(),
                         "sha256": file_sha256(manifest_path), "size_bytes": manifest_path.stat().st_size}
    handoff_path = run_root / "data" / "jobs" / "fixture" / "attempts" / "attempt_0001" / "handoff.json"
    write_fixture_handoff(run_root, handoff_path, {"status": "ACCEPTED",
                               "job_id": "fixture", "attempt_id": "attempt_0001",
                               "artifacts": [manifest_artifact], "outputs": {}})
    atomic_json(run_root / "data" / "indices" / "accepted.json", {
        "schema": "appsec-review/accepted-index-set/1", "run_id": RUN_ID,
        "handoff_path": handoff_path.relative_to(run_root).as_posix(),
        "handoff_sha256": file_sha256(handoff_path), "manifest_path": manifest_artifact["path"],
        "manifest_sha256": manifest_artifact["sha256"],
    })
    return runs, ids


def _retrieval_log(core):
    log = core.run_root / "data/logs/pipeline.jsonl"
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]


@pytest.mark.parametrize(("blocked", "profiled"), [
    ("shard_lock", False), ("validation_lock", False), ("file_checks", False), ("digest", False),
    ("validation_lock", True),
])
def test_inventory_threshold_persists_while_reader_is_blocked(tmp_path, monkeypatch, blocked, profiled):
    from contextlib import nullcontext
    from contextvars import copy_context
    from appsec_review.observability import inventory as recorder
    from appsec_review.storage import shared, validation

    runs, _ = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID, limits=RetrievalLimits(timeout_ms=9000))
    watch = recorder._Watch()
    watch.sequence = 0 if profiled else 1
    monkeypatch.setattr(recorder, "_WATCH", watch)
    indexes = ("analysis", "source") if blocked == "shard_lock" else ("source",)
    # Exercise the real five-second timer once. The other cases exercise the same timer at 100ms.
    if blocked != "shard_lock":
        monkeypatch.setattr(recorder, "_SLOW_NS", 100_000_000)
    ready, release = threading.Event(), threading.Event()
    write = core.log.write

    def persist(event, **kwargs):
        record = write(event, **kwargs)
        if event == "RETRIEVAL_INVENTORY_SLOW":
            ready.set()
        return record

    monkeypatch.setattr(core.log, "write", persist)
    if blocked in ("file_checks", "digest"):
        module, name = (shared, "safe_path") if blocked == "file_checks" else (validation, "file_sha256")
        original = getattr(module, name)

        def delayed(*args, **kwargs):
            assert release.wait(7)
            return original(*args, **kwargs)

        monkeypatch.setattr(module, name, delayed)

    with validation.validation_scope(core.run_root) as scope, ThreadPoolExecutor(1) as pool:
        lock = nullcontext()
        if blocked == "validation_lock":
            lock = scope.lock
        elif blocked == "shard_lock":
            lock = core._shard_cache[("source", "default", core.indexes["source"][0]["sha256"])].lock
        with lock:
            result = pool.submit(copy_context().run, core.dataset_inventory, indexes)
            try:
                assert ready.wait(7) and not result.done()
                [pending] = [r["details"] for r in _retrieval_log(core) if r["event_type"] == "RETRIEVAL_INVENTORY_SLOW"]
                assert pending["current_phase"] == blocked
                sample = pending["activity_sample"]
                assert sample["state"] == "sampled"
                [shard] = [op for op in sample["operations"] if op["phase"] == "inventory.shard"]
                assert shard["object_sha256"] == core.indexes["source"][0]["sha256"]
                assert shard["inventory_request_id"] == pending["inventory_request_id"]
                assert pending["shards_completed"] == len(indexes) - 1
                assert pending["shards_expected"] == len(indexes)
                assert pending["active_inventories_process"] >= 1
                if profiled:
                    assert pending["phase_timing"] == "exclusive" and pending["thread_cpu_lower_bound"]
                    assert pending["phases"][blocked]["wall_ns"] >= 0.8 * recorder._SLOW_NS
                else:
                    assert pending["phase_timing"] == "not_measured" and pending["phases"] is None
                    assert pending["thread_cpu_ns"] is None and pending["thread_cpu_lower_bound"] is None
            finally:
                release.set()
        assert result.result()["source"][0]["entity_count"] == 1
    [done] = [r["details"] for r in _retrieval_log(core) if r["event_type"] == "RETRIEVAL_QUERY"]
    sample = done["inventory_timing"]
    assert done["inventory_request_id"] == pending["inventory_request_id"] == sample["inventory_request_id"]
    assert sample["reason"] == "slow" and sample["thread_cpu_lower_bound"] is False
    assert sample["shards_completed"] == sample["shards_expected"] == len(indexes)
    assert sample["wall_ns"] >= recorder._SLOW_NS and sample["thread_cpu_ns"] > 0
    if profiled:
        assert sample["wall_ns"] == sum(p["wall_ns"] for p in sample["phases"].values())
        assert sample["thread_cpu_ns"] == sum(p["thread_cpu_ns"] for p in sample["phases"].values())
    else:
        assert sample["phase_timing"] == "not_measured" and sample["phases"] is None
    assert "auth.c" not in json.dumps(sample) and str(tmp_path) not in json.dumps(sample)


@pytest.mark.parametrize("failure", ["timeout", "integrity"])
def test_inventory_failure_reference_reaches_job_status(tmp_path, monkeypatch, failure):
    from datetime import datetime, timezone
    from appsec_review.config import load_config
    from appsec_review.observability import inventory as recorder
    from appsec_review.retrieval.core import RetrievalGap, RetrievalIntegrityError
    from appsec_review.runtime import Job, JobRunner, Unit
    from tests.test_job_runtime import write_config

    watch = recorder._Watch()
    watch.sequence = 1  # Even unprofiled failures below the watch threshold need a terminal diagnostic.
    monkeypatch.setattr(recorder, "_WATCH", watch)

    # The handler publishes only inert fixture indexes in its own application run.
    expected = {}
    def fail(_unit):
        runs, _ = _fixture(tmp_path)
        core = RetrievalCore(runs, RUN_ID, limits=RetrievalLimits(timeout_ms=0 if failure == "timeout" else 2000))
        expected.update(core.indexes["source"][0])
        if failure == "integrity":
            shard = core.run_root / core.indexes["source"][0]["relative_path"]
            shard.chmod(0o600)
            with shard.open("ab") as stream:
                stream.write(b"changed")
        try:
            core.dataset_inventory(("source",))
        except (RetrievalGap, RetrievalIntegrityError) as exc:
            raise RuntimeError("unit boundary") from exc

    job = Job("job_fixture", "fixture", fail, units=(Unit("work.only", fail),))
    runner = JobRunner(load_config(write_config(tmp_path)))
    with pytest.raises(RuntimeError, match="unit boundary") as caught:
        runner.run(job, now=datetime(2026, 10, 8, tzinfo=timezone.utc))
    boundary = caught.value.__cause__
    assert isinstance(boundary, RuntimeError) and str(boundary) == "unit boundary"
    original = boundary.__cause__
    if failure == "timeout":
        assert isinstance(original, RetrievalGap) and isinstance(original.__cause__, sqlite3.OperationalError)
        assert str(original) == "dataset inventory execution-time budget exceeded"
    else:
        assert isinstance(original, RetrievalIntegrityError) and "integrity mismatch" in str(original)
    root = tmp_path / "runs" / RUN_ID
    events = [json.loads(l) for l in (root / "data/logs/pipeline.jsonl").read_text().splitlines()]
    [audit] = [r["details"] for r in events if r["event_type"] == "RETRIEVAL_QUERY"]
    assert audit["status"] == ("timeout" if failure == "timeout" else "error")
    timing = audit["inventory_timing"]
    assert timing["reason"] == "failure" and timing["phase_timing"] == "not_measured"
    assert timing["phases"] is None and timing["thread_cpu_ns"] > 0
    from hashlib import sha256
    [fault] = [r["details"] for r in events if r["event_type"] == "FAULT_CONTEXT"]
    assert fault["fault_context_id"] == audit["fault_context_id"]
    [seen] = [op for op in fault["operations"] if op["operation_id"] == fault["observing_operation_id"]]
    assert seen["phase"] == ("retrieval.deadline" if failure == "timeout" else "file.metadata")
    assert seen["run_relative_path_sha256"] == sha256(expected["relative_path"].encode()).hexdigest()
    assert seen["inventory_request_id"] == audit["inventory_request_id"]
    [shard_op] = [op for op in fault["operations"] if op["phase"] == "inventory.shard"]
    assert shard_op["object_sha256"] == expected["sha256"]
    assert not any(op["phase"].startswith(("model.", "sqlite.")) for op in fault["operations"])
    for event in ("TASK_FAILED", "JOB_FAILED"):
        rows = [r["details"] for r in events if r["event_type"] == event]
        assert rows and all(row["fault_context_id"] == audit["fault_context_id"] for row in rows)
        assert rows and all(row["inventory_request_id"] == audit["inventory_request_id"] for row in rows)
    attempt = root / "jobs/job_fixture/default/attempt_0001"
    assert json.loads((attempt / "status.json").read_bytes())["error"]["inventory_request_id"] == audit["inventory_request_id"]
    assert json.loads((attempt / "status.json").read_bytes())["error"]["fault_context_id"] == fault["fault_context_id"]


def test_inventory_diagnostics_do_not_log_per_shard_or_sample_every_healthy_call(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from appsec_review.observability import inventory as recorder

    monkeypatch.setattr(recorder, "_WATCH", recorder._Watch())
    runs, _ = _fixture(tmp_path, duplicate_symbol=True)
    core = RetrievalCore(runs, RUN_ID)
    pressure_reads = []
    open_path = Path.open

    def no_psi(path, *args, **kwargs):
        if path.parent == Path("/proc/pressure"):
            pressure_reads.append(path.name)
            raise FileNotFoundError("PSI unavailable")
        return open_path(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", no_psi)
    # Count only recorder clocks on the caller, not retrieval deadlines, the sampler, or pipeline logging.
    clock_reads = []
    clock = recorder.time
    caller = threading.get_ident()

    def counted_clock(name):
        def read():
            if threading.get_ident() == caller:
                clock_reads.append(name)
            return getattr(clock, name)()
        return read

    monkeypatch.setattr(recorder, "time", SimpleNamespace(
        monotonic_ns=counted_clock("monotonic_ns"), thread_time_ns=counted_clock("thread_time_ns")))
    results = [core.dataset_inventory(("analysis", "observations"))]
    assert clock_reads.count("thread_time_ns") > 5
    for _ in range(2):
        clock_reads.clear()
        results.append(core.dataset_inventory(("analysis", "observations")))
        assert clock_reads.count("monotonic_ns") <= 2 and clock_reads.count("thread_time_ns") <= 2
    assert results[0] == results[1] == results[2]
    audits = [r["details"] for r in _retrieval_log(core)]
    assert len(audits) == len({row["inventory_request_id"] for row in audits}) == 3
    [sample] = [row["inventory_timing"] for row in audits if "inventory_timing" in row]
    assert sample["reason"] == "healthy" and sample["shards_completed"] == 5 and sample["phase_timing"] == "exclusive"
    assert sample["host_psi_some_avg10_pct"] is None and sorted(pressure_reads) == ["cpu", "io", "memory"]
    assert sample["phases"]["sqlite"]["wall_ns"] > 0 and sample["phases"]["assembly"]["wall_ns"] > 0
    assert not recorder._WATCH.pending and recorder._WATCH.active == 0


def test_saturated_inventory_watch_never_blocks_or_loses_terminal_diagnostics(tmp_path, monkeypatch):
    from appsec_review.observability import inventory as recorder

    runs, _ = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    monkeypatch.setattr(recorder, "_WATCH", recorder._Watch())
    monkeypatch.setattr(recorder, "_CAPACITY", 1)
    monkeypatch.setattr(recorder, "_SLOW_NS", 150_000_000)
    both_entered = threading.Barrier(3)
    release, persisted = threading.Event(), threading.Event()
    inventory, write = core._dataset_inventory, core.log.write

    def wait_then_read(names, deadline):
        both_entered.wait(timeout=2)
        assert release.wait(2)
        return inventory(names, deadline)

    def signal_after_write(event, **kwargs):
        record = write(event, **kwargs)
        if event == "RETRIEVAL_INVENTORY_SLOW":
            persisted.set()
        return record

    monkeypatch.setattr(core, "_dataset_inventory", wait_then_read)
    monkeypatch.setattr(core.log, "write", signal_after_write)
    with ThreadPoolExecutor(2) as pool:
        futures = [pool.submit(core.dataset_inventory, ("source",)) for _ in range(2)]
        try:
            both_entered.wait(timeout=2)
            # Ensure both calls, including the unwatched one, exceed the terminal sampling threshold.
            release.wait(recorder._SLOW_NS / 1e9)
            assert persisted.wait(1)
        finally:
            release.set()
        assert futures[0].result() == futures[1].result()
    rows = _retrieval_log(core)
    [live] = [r["details"] for r in rows if r["event_type"] == "RETRIEVAL_INVENTORY_SLOW"]
    assert live["active_inventories_process"] == 2
    done = [r["details"]["inventory_timing"] for r in rows if r["event_type"] == "RETRIEVAL_QUERY"]
    assert {r["watch"] for r in done} == {"capacity", "registered"}
    assert {r["active_inventories_at_entry"] for r in done} == {1, 2}
    assert len({r["inventory_request_id"] for r in done}) == 2
    assert all(r["reason"] == "slow" and r["shards_completed"] == 1 for r in done)


def _assert_connections_closed(connections):
    closed = []
    for database in connections:
        try:
            database.set_authorizer(None)
        except sqlite3.ProgrammingError:
            closed.append(True)
        else:
            closed.append(False)
        finally:
            database.close()
    assert connections
    assert all(closed), f"{closed.count(False)} query connections remained open"


@pytest.mark.parametrize("query", ["find", "search", "coverage"])
@pytest.mark.parametrize("denied", [False, True], ids=["success", "sql-error"])
def test_query_connections_close_after_success_or_error(tmp_path, monkeypatch, query, denied):
    runs, ids = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    connections = []
    original = core._database

    def opened(identity, deadline):
        database = original(identity, deadline)
        connections.append(database)
        if denied:
            database.set_authorizer(lambda *_args: sqlite3.SQLITE_DENY)
        return database

    monkeypatch.setattr(core, "_database", opened)
    parameters = {"indexes": ("source",)}
    if query == "find":
        parameters["identity"] = ids["file"]
    elif query == "search":
        parameters["query"] = "authenticate"
    try:
        if denied:
            with pytest.raises(sqlite3.DatabaseError, match="not authorized"):
                getattr(core, query)(**parameters)
        else:
            assert getattr(core, query)(**parameters)["results"]
    finally:
        _assert_connections_closed(connections)


def test_batch_routes_only_hits_but_preserves_all_gaps_and_read_receipts(tmp_path, monkeypatch):
    runs, ids = _fixture(tmp_path, duplicate_symbol=True)
    core = RetrievalCore(runs, RUN_ID)
    selected = ("analysis", "build", "links")
    assert core.dataset_inventory(("analysis",))["analysis"][1]["projection_counts"] == {"cfg_function": 0, "syntax": 1}
    first = core.find(identity=ids["symbol"], indexes=selected, limit=1)
    observed, statements, connections = [], [], []
    original_open = core._database

    def opened(shard, deadline):
        db = original_open(shard, deadline)
        db.set_trace_callback(statements.append)
        connections.append(db)
        return db

    monkeypatch.setattr(core, "_database", opened)
    symbol, ast, miss = ids["symbol"], ids["ast"], ids["file"]
    responses = core.resolve_identities((ast, miss, symbol, ast), indexes=selected)
    assert list(responses) == [ast, miss, symbol]
    events = _retrieval_log(core)
    parents = [event["details"] for event in events if event["event_type"] == "RETRIEVAL_QUERY"]
    assert [p["mcp_tool"] for p in parents] == ["dataset_inventory", "find", "resolve_identities"]
    inventory, cold, batch = parents
    assert (inventory["shards_candidate"], inventory["shards_opened"], inventory["snapshot_cache_misses"]) == (2, 2, 2)
    assert inventory["route_cache_hit"] is None
    assert (cold["shards_candidate"], cold["shards_opened"], cold["snapshot_cache_hits"],
            cold["snapshot_cache_misses"], cold["route_cache_hit"]) == (3, 3, 2, 1, False)
    assert (batch["shards_candidate"], batch["shards_opened"], batch["snapshot_cache_hits"],
            batch["snapshot_cache_misses"], batch["route_cache_hit"]) == (3, len(connections), 3, 0, True)
    assert batch["result_count"] == 2
    audits = [event["details"] for event in events if event["event_type"] == "RETRIEVAL_SUBOP_COMPLETED"]
    assert all((a["parent_tool"], a["parent_query_sha256"]) == ("resolve_identities", batch["query_sha256"])
               and not any(a[key] for key in ("shards_candidate", "shards_opened", "snapshot_cache_hits",
                                              "snapshot_cache_misses")) and a["route_cache_hit"] is None for a in audits)
    assert len(audits) == 1
    assert audits[0]["filters"] == {
        "identity": ast, "identity_count": 3, "identities_sample": [ast, miss, symbol], "hit_count": 2, "miss_count": 1,
        "kind": None, "name": None, "path": None, "indexes": list(selected), "limit": 1}
    assert audits[0]["result_count"] == 2
    assert {k: v for k, v in responses[symbol].items() if k != "duration_ms"} == {
        k: v for k, v in first.items() if k != "duration_ms"}
    assert first["results"][0]["shard_id"] == "default"
    assert responses[ast]["results"][0]["identity"] == ast
    assert responses[miss]["results"] == []
    assert responses[miss]["coverage_gaps"] == ["analysis/z-copy: duplicate scope is partial",
                                              "build/default: link map was unavailable", "links index is unavailable"]
    payload_reads = [sql for sql in statements if "FROM entities e LEFT JOIN locations" in sql]
    assert len(payload_reads) == len(connections) == 2
    assert ast in payload_reads[0] and symbol in payload_reads[0]
    _assert_connections_closed(connections)
    connections.clear()
    assert not core.find(identity=miss, indexes=selected)["results"] and not connections
    negative = _retrieval_log(core)[-1]["details"]
    assert (negative["shards_candidate"], negative["shards_opened"], negative["route_cache_hit"]) == (3, 0, True)
    assert not core.resolve_identities((symbol,), indexes=())[symbol]["results"] and not connections
    assert core.find(identity=symbol, indexes=selected, limit=1,
                     cursor=responses[symbol]["pagination"]["next_cursor"])["results"][0]["shard_id"] == "z-copy"
    _assert_connections_closed(connections)
    assert not core.find(identity=symbol, indexes=selected, name="wrong")["results"]


def test_cached_inventory_coverage_and_miss_revalidate_nonmatching_bytes(tmp_path, monkeypatch):
    from appsec_review.retrieval.core import RetrievalIntegrityError
    from appsec_review.storage.validation import validation_scope

    runs, ids = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    with validation_scope(core.run_root):
        inventory = core.dataset_inventory(("links", "observations"))
        assert inventory["links"] == []
        codeql, empty, semgrep = inventory["observations"]
        assert empty["entity_count"] == 0 and empty["coverage_gaps"] == ["gitleaks scanner was unavailable"]
        assert codeql["entity_count"] == 1 and semgrep["kind_counts"] == {"evidence_artifact": 1, "tool_observation": 1}
        assert semgrep["sha256"] == core.indexes["observations"][-1]["sha256"]
        assert semgrep["producer"] == {"fixture": "observations"}
        empty["coverage_gaps"].clear()
        semgrep["kind_counts"].clear()
        assert core.find(identity=ids["file"], indexes=("observations",))["results"] == []
        monkeypatch.setattr(core, "_database", lambda *_: pytest.fail("warm non-payload read opened SQLite"))
        assert core.dataset_inventory(("observations",))["observations"][-1]["kind_counts"]["tool_observation"] == 1
        assert core.coverage(indexes=("observations",))["coverage_gaps"] == [
            "observations/gitleaks: gitleaks scanner was unavailable"]
        path = core.run_root / core.indexes["observations"][1]["relative_path"]
        old = path.stat()
        path.chmod(0o644)
        with path.open("r+b") as stream:
            stream.write(b"X")
        os.utime(path, ns=(old.st_atime_ns, old.st_mtime_ns))
        with pytest.raises(RetrievalIntegrityError, match="integrity"):
            core.resolve_identities((ids["file"],), indexes=("observations",))
        with pytest.raises(RetrievalIntegrityError, match="integrity"):
            core.dataset_inventory(("observations",))
        logs = _retrieval_log(core)
        audit = logs[-1]["details"]
        assert audit["shards_opened"] == 0 and audit["snapshot_cache_hits"] > 0
        [fault] = [row["details"] for row in logs if row["event_type"] == "FAULT_CONTEXT"
                   and row["details"]["fault_context_id"] == audit["fault_context_id"]]
        [observer] = [op for op in fault["operations"] if op["operation_id"] == fault["observing_operation_id"]]
        assert observer["phase"] == "file.metadata"
        assert observer["object_sha256"] == core.indexes["observations"][1]["sha256"]
        assert not any(op["phase"].startswith(("sqlite.", "file.open", "file.read", "model."))
                       for op in fault["operations"])
        with pytest.raises(RetrievalIntegrityError, match="integrity"):
            core.coverage(indexes=("observations",))


def test_concurrent_route_build_and_interrupted_retry(tmp_path, monkeypatch):
    runs, ids = _fixture(tmp_path)
    clock = [0.0]
    core = RetrievalCore(runs, RUN_ID, clock=lambda: clock[0])
    scans, connections = [], []
    original = core._database

    def opened(shard, deadline):
        db = original(shard, deadline)

        def trace(sql):
            if sql == "SELECT identity FROM entities":
                scans.append(sql)
                if len(scans) == 1:
                    clock[0] = deadline + 1

        db.set_trace_callback(trace)
        if not scans:
            connections.append(db)
        return db

    monkeypatch.setattr(core, "_database", opened)
    ids_to_find = (ids["symbol"], ids["file"])
    timed = core.resolve_identities(ids_to_find, indexes=("analysis",))
    assert all(entry["status"] == "timeout" and entry["truncated"] and not entry["results"] for entry in timed.values())
    _assert_connections_closed(connections)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: core.resolve_identities(ids_to_find, indexes=("analysis",)), range(8)))
    assert all(item[ids["symbol"]]["results"][0]["name"] == "authenticate" and not item[ids["file"]]["results"]
               for item in results)
    assert len(scans) == 2  # interrupted build + one complete build shared by the readers


def test_selected_warm_negative_and_inventory_preflight_without_sqlite(tmp_path, monkeypatch):
    from appsec_review.retrieval.core import RetrievalIntegrityError
    from appsec_review.storage.validation import validation_scope

    runs, _ids = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    missing = LogicalIdentity.derive(EntityKind.IR_ENTITY, "target-sha256:" + "1" * 64, {"absent": True}).value
    connections = []
    connect = sqlite3.connect

    def counted(*args, **kwargs):
        db = connect(*args, **kwargs)
        connections.append(db)
        return db

    monkeypatch.setattr(sqlite3, "connect", counted)
    with validation_scope(core.run_root):
        assert not core.resolve_identities([missing], indexes=("precomputed",))[missing]["results"]
        parent = _retrieval_log(core)[-1]
        assert parent["event_type"] == "RETRIEVAL_QUERY"
        assert parent["details"]["shards_opened"] == len(connections) > 0
        _assert_connections_closed(connections)
        assert core.dataset_inventory(("precomputed",))["precomputed"][0]["entity_count"] == 1
        monkeypatch.setattr(sqlite3, "connect", lambda *a, **kw: pytest.fail("warm preflight opened SQLite"))
        assert not core.resolve_identities([missing], indexes=("precomputed",))[missing]["results"]
        assert core.dataset_inventory(("precomputed",))["precomputed"][0]["entity_count"] == 1

    monkeypatch.setattr(sqlite3, "connect", connect)
    shard_path = core.run_root / core.indexes["precomputed"][0]["relative_path"]
    shard_path.chmod(0o644)
    shard_path.write_bytes(b"changed after warmup")
    with pytest.raises(RetrievalIntegrityError):
        core.resolve_identities([missing], indexes=("precomputed",))
    with pytest.raises(RetrievalIntegrityError):
        core.dataset_inventory(("precomputed",))

def test_manifest_verification_connections_close(tmp_path, monkeypatch):
    runs, _ids = _fixture(tmp_path)
    original = sqlite3.connect
    connections = []

    def opened(*args, **kwargs):
        # Shards are verified on worker threads; this lets the test's thread ask whether they were closed.
        database = original(*args, **{**kwargs, "check_same_thread": False})
        connections.append(database)
        return database

    monkeypatch.setattr(sqlite3, "connect", opened)
    try:
        assert RetrievalCore(runs, RUN_ID).indexes
    finally:
        _assert_connections_closed(connections)


def test_database_setup_connections_close_on_error(tmp_path, monkeypatch):
    runs, _ids = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    path = core.run_root / "empty.sqlite"
    sqlite3.connect(path).close()
    identity = {**core.indexes["source"][0], "relative_path": path.name, "sha256": file_sha256(path)}
    original = sqlite3.connect
    connections = []

    def opened(*args, **kwargs):
        database = original(*args, **kwargs)
        connections.append(database)
        return database

    monkeypatch.setattr(sqlite3, "connect", opened)
    try:
        with pytest.raises(sqlite3.OperationalError, match="no such table: metadata"):
            core._verified_database(identity, core.clock() + 10)
    finally:
        _assert_connections_closed(connections)


def test_identity_and_location_contracts_reject_unsafe_or_ambiguous_values() -> None:
    for kind in EntityKind:
        assert LogicalIdentity.parse(LogicalIdentity.derive(kind, "snapshot", {"id": kind.value}).value).kind == kind
    with pytest.raises(ValueError, match="traversal"):
        SourceLocation("snapshot", "../secret", "0" * 64, 0, 1, 1, 1, 1, 1, {}, "x", 1.0)
    with pytest.raises(ValueError, match="ambiguity"):
        RelationRecord(RelationKind.CALLS,
                       LogicalIdentity.derive(EntityKind.SYMBOL, "s", {"id": 1}).value,
                       LogicalIdentity.derive(EntityKind.SYMBOL, "s", {"id": 2}).value,
                       False, 0.5)
    sanitized = sanitize_producer_data({"environment": {"API_TOKEN": "do-not-return"},
                                        "argv": ["cc", "--password", "do-not-return", "auth.c"]})
    assert "do-not-return" not in json.dumps(sanitized) and sanitized["environment"]["API_TOKEN"] == "<redacted>"
    assert set(RelationKind) == {RelationKind(value) for value in (
        "DECLARES", "DEFINES", "REFERENCES", "CALLS", "CONTAINS", "GENERATED_FROM", "COMPILES_TO",
        "LINKS_INTO", "DEPENDS_ON", "OBSERVED_AT", "DERIVED_FROM", "SUPPORTS", "CONTRADICTS",
        "FLOWS_TO", "SAME_AS", "AFFECTED_BY", "GUARDS")}


def test_trace_hashes_each_shard_once_per_operation_and_rechecks_next_call(tmp_path, monkeypatch):
    from collections import Counter
    from appsec_review.storage import validation

    runs, ids = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    digest = validation.file_sha256
    calls = []

    def counted(path):
        if path.suffix == ".sqlite":
            calls.append(path)
        return digest(path)

    monkeypatch.setattr(validation, "file_sha256", counted)
    shards = {core.run_root / item["relative_path"] for item in core.manifest["indexes"]}
    for repetition in (1, 2):
        trace = core.trace(identity=ids["observation"], depth=2)
        assert max(item["depth"] for item in trace["results"]) == 2
        assert Counter(calls) == {path: repetition for path in shards}
        assert validation.current_validation(core.run_root) is None
    path = core.run_root / core.indexes["source"]["relative_path"]
    path.chmod(0o644)
    with path.open("ab") as stream:
        stream.write(b"changed after the previous operation")
    with pytest.raises(ValueError, match="integrity"):
        core.trace(identity=ids["observation"], depth=2)


def test_three_repeat_trace_work_comparison(tmp_path, monkeypatch):
    from statistics import median
    from time import perf_counter_ns
    from appsec_review.observability import EventLog, PipelineLog
    from appsec_review.observability.spans import operation_span
    from appsec_review.storage import validation

    runs, ids = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    events = EventLog(core.run_root / "data/logs/trace-comparison.jsonl",
                      PipelineLog(core.run_root), {"run_id": RUN_ID})
    shards = {core.run_root / item["relative_path"] for item in core.manifest["indexes"]}
    unique_bytes = sum(path.stat().st_size for path in shards)

    opened = []

    def prior_per_open_verification(root, path, expected):
        assert path in shards and root == core.run_root
        opened.append(path)
        actual = file_sha256(path)
        if actual != expected:
            raise ValueError("fixture target evidence integrity mismatch")
        return actual

    samples = []
    expected_result = None
    for repetition in range(3):
        order = ("prior_per_open", "operation_scoped")
        if repetition % 2:
            order = tuple(reversed(order))
        for variant in order:
            core = RetrievalCore(runs, RUN_ID)
            opened.clear()
            with monkeypatch.context() as patch:
                if variant == "prior_per_open":
                    patch.setattr(validation, "verified_digest", prior_per_open_verification)
                started = perf_counter_ns()
                with operation_span(events, "fixture.trace_comparison") as span:
                    result = core.trace(identity=ids["observation"], depth=2)
                elapsed_ms = (perf_counter_ns() - started) / 1_000_000
            comparable = {key: result[key] for key in ("results", "coverage_gaps", "pagination")}
            if expected_result is None:
                expected_result = comparable
            assert comparable == expected_result
            if variant == "prior_per_open":
                assert set(opened) == shards and len(opened) > len(shards)
                hashed, hashed_bytes = len(opened), sum(path.stat().st_size for path in opened)
            else:
                hashed, hashed_bytes = len(shards), unique_bytes
            assert span.counters["target_hash_objects"] == hashed
            assert span.counters["target_hash_bytes"] == hashed_bytes
            samples.append({"repetition": repetition + 1, "variant": variant,
                            "order": list(order), "wall_ms": elapsed_ms,
                            "work": dict(span.counters)})
    medians = {
        variant: median(item["wall_ms"] for item in samples if item["variant"] == variant)
        for variant in ("prior_per_open", "operation_scoped")}
    hash_bytes = {
        variant: median(item["work"]["target_hash_bytes"] for item in samples if item["variant"] == variant)
        for variant in medians}
    work_reduction = 100 * (1 - hash_bytes["operation_scoped"] / hash_bytes["prior_per_open"])
    assert work_reduction >= 40
    report = {
        "schema": "appsec-review/fixture-trace-comparison/1",
        "assurance_mode": "strict",
        "baseline": "prior per-open target-shard verification, not a historical end-to-end run",
        "cache_state": "constructor-warmed fixture shards; no cold or CodeQL tool-cache trial",
        "manifest_sha256": core.manifest_sha256,
        "target_snapshot": core.manifest["target_snapshot"],
        "samples": samples, "median_wall_ms": medians,
        "hash_work_reduction_percent": work_reduction,
        "component_wall_reduction_percent": 100 * (
            1 - medians["operation_scoped"] / medians["prior_per_open"]),
        "equal_results_and_gaps": True,
        "p7_overhead_gate": "not_established_component_only",
        "p7_codeql_nonregression_gate": "not_measured",
        "limitations": ["small warm fixture", "only three repetitions", "shared-host timing noise",
                        "no managed, package, cold-work or resume comparison",
                        "no production performance claim"],
    }
    atomic_json(tmp_path / "trace-comparison.json", report)
    print(json.dumps(report, sort_keys=True))


def test_precomputed_and_hotspot_queries_are_bounded_and_report_missing_sets(tmp_path: Path) -> None:
    runs, ids = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    hotspot = core.query_hotspots(scope="file", path="src/auth.c", min_score=80)
    assert [item["identity"] for item in hotspot["results"]] == [ids["priority"]]
    assert core.query_hotspots(min_score=90)["results"] == []
    facts = core.query_precomputed(query_set="symbol_links", subject=ids["symbol"], path="src/auth.c")
    assert [item["identity"] for item in facts["results"]] == [ids["precomputed"]]
    absent = core.query_precomputed(query_set="history_context", subject=ids["symbol"])
    assert absent["results"] == [] and \
        "accepted precomputed history_context index is unavailable" in absent["coverage_gaps"]
    for retired in ("arbitrary", "call_graph", "dataflow"):
        with pytest.raises(ValueError, match="precomputed query set"):
            core.query_precomputed(query_set=retired)
    with pytest.raises(ValueError, match="traversal"):
        core.query_hotspots(path="../outside")


def test_search_filters_pagination_tamper_and_explicit_gaps(tmp_path: Path) -> None:
    runs, _ = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    page = core.search(query="authenticate", indexes=("analysis",), kinds=("symbol",), limit=1)
    assert page["results"][0]["kind"] == "symbol"
    first = core.search(query="token", limit=1)
    assert first["pagination"]["next_cursor"]
    second = core.search(query="token", limit=1, cursor=first["pagination"]["next_cursor"])
    assert second["results"] != first["results"]
    with pytest.raises(ValueError, match="tampered"):
        core.search(query="token", limit=1, cursor=first["pagination"]["next_cursor"] + "x")
    with pytest.raises(ValueError, match="traversal"):
        core.find(path="../outside")
    missing = core.search(query="anything", indexes=("compiled",))
    assert missing["results"] == [] and "compiled index is unavailable" in missing["coverage_gaps"]
    coverage = core.coverage(indexes=("observations",))
    assert {item["shard_id"] for item in coverage["results"]} == {
        "codeql-cpp-cpp-native-main", "gitleaks", "semgrep"}
    assert any("observations/gitleaks" in gap for gap in coverage["coverage_gaps"])
    page = core.coverage(indexes=("observations",), limit=1)
    assert page["pagination"]["next_cursor"]
    next_page = core.coverage(indexes=("observations",), limit=1,
                              cursor=page["pagination"]["next_cursor"])
    assert next_page["results"][0]["shard_id"] != page["results"][0]["shard_id"]
    source_coverage = core.coverage(indexes=("source",))["results"][0]
    assert source_coverage["entity_kinds"] == {"source_file": 1}
    assert source_coverage["entity_count"] == 1 and source_coverage["relation_count"] == 0
    assert source_coverage["producer"]["fixture"] == "source"


def test_manifest_rejects_duplicate_composite_shard_identity(tmp_path: Path) -> None:
    runs, _ = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    item = next(value for value in core.manifest["indexes"]
                if value["name"] == "observations" and value["shard_id"] == "semgrep")
    identity = IndexIdentity(**{**item, "gaps": tuple(item.get("gaps", ()))})
    with pytest.raises(ValueError, match="duplicate index shard"):
        write_manifest(core.run_root / "data" / "indices" / "manifests" / "duplicate.json",
                       run_id=RUN_ID, target_snapshot=core.manifest["target_snapshot"],
                       target_root=core.target_root, indexes=(identity, identity))


def test_attempt_input_manifest_is_pinned_to_exact_parallel_handoffs(tmp_path: Path) -> None:
    runs, _ = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    run_root = core.run_root
    base_path = run_root / "data" / "indices" / "manifests" / "fixture.json"
    base_sha = file_sha256(base_path)
    identities = [IndexIdentity(**{**item, "gaps": tuple(item.get("gaps", ()))})
                  for item in core.manifest["indexes"]]

    handoffs = {}
    for job_id, selected in (("job_branch_a", identities[:1]), ("job_branch_b", identities[1:2])):
        manifest = run_root / "data" / "indices" / "manifests" / f"{job_id}.json"
        write_manifest(manifest, run_id=RUN_ID, target_snapshot=core.manifest["target_snapshot"],
                       target_root=core.target_root, indexes=selected,
                       upstream_manifests=({"path": base_path.relative_to(run_root).as_posix(),
                                            "sha256": base_sha},))
        artifact = {"path": manifest.relative_to(run_root).as_posix(),
                    "sha256": file_sha256(manifest), "size_bytes": manifest.stat().st_size}
        handoff = run_root / "data" / "jobs" / job_id / "attempts" / "attempt_0001" / "handoff.json"
        write_fixture_handoff(run_root, handoff, {"status": "ACCEPTED",
                              "job_id": job_id, "attempt_id": "attempt_0001", "artifacts": [artifact],
                              "outputs": {"publication.publish": {"index_manifest": artifact}},
                              "upstream_handoff_sha256": {}})
        handoffs[job_id] = file_sha256(handoff)

    # A later run-wide publication is intentionally irrelevant to the next attempt's exact inputs.
    accepted = run_root / "data" / "indices" / "accepted.json"
    accepted.write_text("{}\n", encoding="utf-8")
    attempt = run_root / "data" / "jobs" / "job_consumer" / "attempts" / "attempt_0001"
    attempt.mkdir(parents=True)
    path, sha256 = materialize_attempt_input_manifest(
        run_root=run_root, attempt_root=attempt, run_id=RUN_ID,
        target_snapshot=core.manifest["target_snapshot"], target_root=core.target_root,
        upstream_handoffs=handoffs,
    )
    assert path is not None and sha256 == file_sha256(path)
    merged = json.loads(path.read_text(encoding="utf-8"))
    keys = [(item["name"], item["shard_id"]) for item in merged["indexes"]]
    assert len(keys) == len(set(keys)) == len(core.manifest["indexes"])
    assert {item["path"] for item in merged["upstream_manifests"]} == {
        "jobs/job_branch_a/default/attempt_0001/out/index_manifest/job_branch_a.json", "jobs/job_branch_b/default/attempt_0001/out/index_manifest/job_branch_b.json"}


def test_a_job_that_does_not_read_the_target_inherits_the_snapshot_its_upstream_manifests_share(tmp_path: Path) -> None:
    # The launch binds the snapshot "none" to jobs outside the target set (the inference review is one);
    # the composed manifest must carry the real snapshot or every shard fails the loader's snapshot check.
    runs, _ = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    run_root = core.run_root
    base_path = run_root / "data" / "indices" / "manifests" / "fixture.json"
    base_sha = file_sha256(base_path)
    identities = [IndexIdentity(**{**item, "gaps": tuple(item.get("gaps", ()))})
                  for item in core.manifest["indexes"]]
    handoffs = {}
    for job_id, selected in (("job_branch_a", identities[:1]), ("job_branch_b", identities[1:2])):
        manifest = run_root / "data" / "indices" / "manifests" / f"{job_id}.json"
        write_manifest(manifest, run_id=RUN_ID, target_snapshot=core.manifest["target_snapshot"],
                       target_root=core.target_root, indexes=selected,
                       upstream_manifests=({"path": base_path.relative_to(run_root).as_posix(),
                                            "sha256": base_sha},))
        artifact = {"path": manifest.relative_to(run_root).as_posix(),
                    "sha256": file_sha256(manifest), "size_bytes": manifest.stat().st_size}
        handoff = run_root / "data" / "jobs" / job_id / "attempts" / "attempt_0001" / "handoff.json"
        write_fixture_handoff(run_root, handoff, {"status": "ACCEPTED",
                              "job_id": job_id, "attempt_id": "attempt_0001", "artifacts": [artifact],
                              "outputs": {"publication.publish": {"index_manifest": artifact}},
                              "upstream_handoff_sha256": {}})
        handoffs[job_id] = file_sha256(handoff)
    attempt = run_root / "data" / "jobs" / "job_consumer" / "attempts" / "attempt_0001"
    attempt.mkdir(parents=True)
    path, _sha256 = materialize_attempt_input_manifest(
        run_root=run_root, attempt_root=attempt, run_id=RUN_ID, target_snapshot="none", target_root=None,
        upstream_handoffs=handoffs)
    assert json.loads(path.read_text(encoding="utf-8"))["target_snapshot"] == core.manifest["target_snapshot"]
    assert RetrievalCore(runs, RUN_ID, manifest_path=path).manifest["target_snapshot"] == core.manifest["target_snapshot"]


def test_attempt_input_manifest_verifies_each_shared_ancestor_once(tmp_path: Path, monkeypatch) -> None:
    # Every job inherits the catalog lineage, so upstream manifests share ancestors. Verification
    # must be linear in distinct manifests, not in paths through the lineage graph (2**depth here).
    runs, _ = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    run_root = core.run_root
    manifests = run_root / "data" / "indices" / "manifests"
    base = manifests / "fixture.json"
    identities = [IndexIdentity(**{**item, "gaps": tuple(item.get("gaps", ()))})
                  for item in core.manifest["indexes"]]

    def reference(path: Path) -> dict[str, str]:
        return {"path": path.relative_to(run_root).as_posix(), "sha256": file_sha256(path)}

    depth = 8
    layer = [base]
    for level in range(1, depth + 1):
        upstream = tuple(reference(path) for path in layer)
        layer = []
        for side, selected in (("a", identities[:1]), ("b", identities[1:2])):
            path = manifests / f"level-{level}-{side}.json"
            write_manifest(path, run_id=RUN_ID, target_snapshot=core.manifest["target_snapshot"],
                           target_root=core.target_root, indexes=selected if level == depth else (),
                           upstream_manifests=upstream)
            layer.append(path)
    handoffs = {}
    for job_id, path in zip(("job_branch_a", "job_branch_b"), layer):
        artifact = {**reference(path), "size_bytes": path.stat().st_size}
        handoff = run_root / "data" / "jobs" / job_id / "attempts" / "attempt_0001" / "handoff.json"
        write_fixture_handoff(run_root, handoff, {"status": "ACCEPTED",
                              "job_id": job_id, "attempt_id": "attempt_0001", "artifacts": [artifact],
                              "outputs": {"publication.publish": {"index_manifest": artifact}},
                              "upstream_handoff_sha256": {}})
        handoffs[job_id] = file_sha256(handoff)

    from appsec_review.retrieval import index as index_module
    verifications = []
    original = index_module.swift_enabled_from_run  # read once per full manifest verification

    def counting(run_root_arg):
        verifications.append(run_root_arg)
        return original(run_root_arg)

    monkeypatch.setattr(index_module, "swift_enabled_from_run", counting)
    attempt = run_root / "data" / "jobs" / "job_consumer" / "attempts" / "attempt_0001"
    attempt.mkdir(parents=True)
    path, sha256 = materialize_attempt_input_manifest(
        run_root=run_root, attempt_root=attempt, run_id=RUN_ID,
        target_snapshot=core.manifest["target_snapshot"], target_root=core.target_root,
        upstream_handoffs=handoffs,
    )
    assert path == attempt / "inputs" / "retrieval-manifest.json" and sha256 == file_sha256(path)
    distinct = 1 + 2 * depth + 1  # the base, two per level, and the merged input manifest
    assert len(verifications) == distinct
    merged = json.loads(path.read_text(encoding="utf-8"))
    assert {(item["name"], item["shard_id"]) for item in merged["indexes"]} >= {
        (item.name, item.shard_id) for item in identities[:2]}


def test_specialized_index_manifest_preserves_upstream_retrieval_lineage(tmp_path: Path) -> None:
    runs, _ = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    run_root = core.run_root
    retrieval_manifest = run_root / "data" / "indices" / "manifests" / "fixture.json"
    retrieval_artifact = {
        "path": retrieval_manifest.relative_to(run_root).as_posix(),
        "sha256": file_sha256(retrieval_manifest),
        "size_bytes": retrieval_manifest.stat().st_size,
    }
    producer_handoff = (
        run_root / "data" / "jobs" / "job_retrieval_producer" / "attempts" / "attempt_0001" / "handoff.json"
    )
    write_fixture_handoff(run_root, producer_handoff, {
        "status": "ACCEPTED",
        "job_id": "job_retrieval_producer", "attempt_id": "attempt_0001",
        "artifacts": [retrieval_artifact],
        "outputs": {"publication.publish": {"index_manifest": retrieval_artifact}},
        "upstream_handoff_sha256": {},
    })

    specialized = run_root / "data" / "indexes" / "owasp" / "manifest.json"
    specialized.parent.mkdir(parents=True)
    atomic_json(specialized, {"schema": "appsec-review/owasp-index-manifest/1", "shards": []})
    specialized_artifact = {
        "path": specialized.relative_to(run_root).as_posix(),
        "sha256": file_sha256(specialized),
        "size_bytes": specialized.stat().st_size,
    }
    specialized_handoff = (
        run_root / "data" / "jobs" / "job_specialized_producer" / "attempts" / "attempt_0001" / "handoff.json"
    )
    write_fixture_handoff(run_root, specialized_handoff, {
        "status": "ACCEPTED", "source_fingerprint": core.manifest["target_snapshot"],
        "job_id": "job_specialized_producer", "attempt_id": "attempt_0001",
        "artifacts": [specialized_artifact],
        "outputs": {"publication.publish": {"index_manifest": specialized_artifact}},
        "upstream_handoff_sha256": {"job_retrieval_producer": file_sha256(producer_handoff)},
    })

    attempt = run_root / "data" / "jobs" / "job_consumer" / "attempts" / "attempt_0001"
    attempt.mkdir(parents=True)
    path, sha256 = materialize_attempt_input_manifest(
        run_root=run_root, attempt_root=attempt, run_id=RUN_ID,
        target_snapshot=core.manifest["target_snapshot"], target_root=core.target_root,
        upstream_handoffs={"job_specialized_producer": file_sha256(specialized_handoff)},
    )

    assert path == retrieval_manifest
    assert sha256 == retrieval_artifact["sha256"]


def test_relationships_excerpt_integrity_and_evidence_resolution(tmp_path: Path) -> None:
    runs, ids = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    trace = core.trace(identity=ids["observation"], depth=2)
    assert {item["kind"] for item in trace["results"]} >= {"OBSERVED_AT", "DERIVED_FROM", "SUPPORTS"}
    ambiguous = core.trace(identity=ids["fact"], depth=1)
    assert any("ambiguous" in gap for gap in ambiguous["coverage_gaps"])
    assert any(not item["exact"] for item in ambiguous["results"])
    with pytest.raises(ValueError, match="bound"):
        core.trace(identity=ids["fact"], depth=9)
    resolved = core.resolve_evidence(identity=ids["observation"])
    assert resolved["results"][0]["entity"]["identity"] == ids["observation"]
    excerpt = core.read_excerpt(identity=ids["symbol"], context_lines=1)
    assert "authenticate" in excerpt["results"][0]["excerpt"]
    (tmp_path / "target" / "src" / "auth.c").write_text("changed\n", encoding="utf-8")
    stale = core.read_excerpt(identity=ids["symbol"])
    assert stale["results"] == [] and "target source changed after indexing" in stale["coverage_gaps"]


def test_integrity_run_isolation_and_manifest_pin(tmp_path: Path) -> None:
    runs, _ = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    with pytest.raises(ValueError, match="pin"):
        RetrievalCore(runs, RUN_ID, manifest_sha256="0" * 64)
    with pytest.raises(ValueError, match="run id"):
        RetrievalCore(runs, "../outside")
    source_path = core.run_root / core.indexes["source"]["relative_path"]
    source_path.chmod(0o644)
    with source_path.open("ab") as stream:
        stream.write(b"tamper")
    with pytest.raises(ValueError, match="integrity"):
        RetrievalCore(runs, RUN_ID)


def test_limits_timeout_audit_redaction_and_concurrent_reads(tmp_path: Path) -> None:
    runs, _ = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID, limits=RetrievalLimits(max_response_bytes=1400))
    response = core.search(query="token", limit=100)
    assert len(json.dumps(response).encode()) <= 1600
    log_text = (runs / RUN_ID / "data" / "logs" / "pipeline.jsonl").read_text(encoding="utf-8")
    assert "verysecretsearch" not in log_text and "query_sha256" in log_text
    audits = [json.loads(line)["details"] for line in log_text.splitlines()
              if json.loads(line)["event_type"] == "RETRIEVAL_QUERY"]
    # The audit record is bounded: a count, a hash and a short sample of the gaps, never the whole list
    # (smoke-cpp run 2026-11-14-0003 wrote 73,378 of these at ~28 KB each and reached a 2.06 GB log).
    assert audits and all(set(item) >= {"gap_count", "gaps_sha256", "gaps"} for item in audits)
    assert all(len(item["gaps"]) <= 5 and all(len(gap) <= 160 for gap in item["gaps"]) for item in audits)
    assert all(item["gap_count"] >= len(item["gaps"]) and len(item["gaps_sha256"]) == 64 for item in audits)
    concurrent = RetrievalCore(runs, RUN_ID)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: concurrent.find(kind="symbol"), range(24)))
    assert all(item["results"][0]["name"] == "authenticate" for item in results)

    ticks = iter((0.0, 3.0, 3.0, 3.0, 3.0))
    timed = RetrievalCore(runs, RUN_ID, limits=RetrievalLimits(timeout_ms=1),
                          clock=lambda: next(ticks, 3.0))
    timeout = timed.coverage()
    assert timeout["truncated"] and "execution-time budget" in timeout["coverage_gaps"][0]


def test_resolution_audit_includes_nested_time_and_resets_caller(tmp_path):
    from itertools import count
    from appsec_review.retrieval.core import retrieval_caller

    runs, ids = _fixture(tmp_path)
    ticks = count()
    core = RetrievalCore(runs, RUN_ID, clock=lambda: next(ticks) / 1000)
    with retrieval_caller(job_id="job_inference_security_review", cell_id="cell-a", role="independent_verifier",
                          turn=2, caller_kind="review_cell"):
        response = core.resolve_evidence(identity=ids["observation"])
    core.find(identity=ids["file"])
    events = [json.loads(line) for line in (runs / RUN_ID / "data/logs/pipeline.jsonl").read_text().splitlines()]
    resolution = next(event for event in events if event.get("details", {}).get("mcp_tool") == "resolve_evidence")
    audit = resolution["details"]
    assert audit["duration_ms"] == response["duration_ms"] and audit["duration_ms"] > 2
    assert "elapsed_ms" not in audit
    assert (resolution["job_id"], audit["cell_id"], audit["role"], audit["turn"], audit["caller_kind"]) == (
        "job_inference_security_review", "cell-a", "independent_verifier", 2, "review_cell")
    assert events[-1]["job_id"] == "retrieval" and "cell_id" not in events[-1]["details"]


@pytest.mark.parametrize(("tool", "id_key", "child_tools"), [
    ("read_excerpt", "symbol", ["find"]), ("resolve_evidence", "observation", ["find", "trace"]),
], ids=["excerpt", "evidence"])
def test_nested_lookup_counters_match_closed_connections(tmp_path, monkeypatch, tool, id_key, child_tools):
    runs, ids = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    connect = sqlite3.connect
    connections = []

    def counted(*args, **kwargs):
        db = connect(*args, **kwargs)
        connections.append(db)
        return db

    monkeypatch.setattr(sqlite3, "connect", counted)
    response = getattr(core, tool)(identity=ids[id_key])
    _assert_connections_closed(connections)
    records = _retrieval_log(core)
    parent, = [e["details"] for e in records if e["event_type"] == "RETRIEVAL_QUERY"]
    children = [e["details"] for e in records if e["event_type"] == "RETRIEVAL_SUBOP_COMPLETED"]
    assert [c["mcp_tool"] for c in children] == child_tools
    assert all((c["parent_tool"], c["parent_query_sha256"]) == (tool, parent["query_sha256"]) for c in children)
    assert parent["mcp_tool"] == tool and parent["gaps_truncated"] is response["gaps_truncated"]
    assert parent["shards_opened"] == len(connections) == sum(c["shards_opened"] for c in children)
    candidates = (
        sum(len(core.indexes.get(idx, ())) for idx in core_mod._EXCERPT_INDEX_HINTS['symbol'])
        if tool == "read_excerpt"
        else sum(map(len, core.indexes.values()))
    )
    assert parent["shards_candidate"] == candidates * len(children)
    assert parent["snapshot_cache_misses"] == candidates and parent["route_cache_hit"] is False
    if len(children) > 1:
        assert children[1]["route_cache_hit"] is None  # trace is a scan, not a point route


def test_application_query_links_fanout_and_resets_after_failure(tmp_path):
    from appsec_review.retrieval.core import retrieval_caller

    runs, ids = _fixture(tmp_path)
    clock = [0.0]
    core = RetrievalCore(runs, RUN_ID, clock=lambda: clock[0])
    with retrieval_caller(job_id="review", cell_id="cell-a", role="reviewer", turn=0, caller_kind="cell"):
        with core.application_query("expand", {"ref": ids["symbol"]}, query_sha256="a" * 64) as complete:
            with retrieval_caller(job_id="review", caller_kind="identity_resolution"):
                with retrieval_caller(job_id="other", caller_kind="fallback", if_unset=True):
                    response = core.find(identity=ids["symbol"], indexes=["analysis"])
            clock[0] += 0.25
            complete({**response, "gaps_truncated": True})
    with pytest.raises(LookupError):
        with core.application_query("expand", {"files": "missing"}):
            raise LookupError("missing")
    core.coverage(indexes=["observations"], limit=1)
    child, success, failure, following = _retrieval_log(core)[-4:]
    assert child["event_type"] == "RETRIEVAL_SUBOP_COMPLETED"
    child = child["details"]
    assert (child["parent_tool"], child["parent_query_sha256"], child["caller_kind"], child["job_id"],
            child["role"], child["cell_id"], child["turn"]) == (
        "expand", "a" * 64, "identity_resolution", "review", "reviewer", "cell-a", 0)
    assert success["event_type"] == failure["event_type"] == following["event_type"] == "RETRIEVAL_QUERY"
    details = success["details"]
    assert (details["duration_ms"], details["gaps_truncated"], details["shards_opened"],
            details["route_cache_hit"], details["caller_kind"]) == (250, True, 1, False, "cell")
    assert failure["details"]["status"] == "error" and failure["details"]["shards_opened"] == 0
    assert following["details"]["parent_tool"] is None and "cell_id" not in following["details"]
    assert (following["details"]["shards_candidate"], following["details"]["shards_opened"]) == (3, 1)


def test_mcp_lookup_correlates_nested_work_without_application_query(tmp_path):
    runs, ids = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    RetrievalMcpAdapter(core).call("read_excerpt", {"identity": ids["symbol"]})
    start, find, excerpt, finish = _retrieval_log(core)[-4:]
    assert [e["event_type"] for e in (start, find, excerpt, finish)] == [
        "MCP_TOOL_STARTED", "RETRIEVAL_SUBOP_COMPLETED", "RETRIEVAL_SUBOP_COMPLETED", "MCP_TOOL_COMPLETED"]
    parent = finish["details"]
    for event, expected_hash in ((find, excerpt["details"]["query_sha256"]), (excerpt, parent["request_sha256"])):
        details = event["details"]
        assert (details["parent_invocation_id"], details["mcp_session_id"], details["parent_query_sha256"]) == (
            parent["mcp_invocation_id"], parent["mcp_session_id"], expected_hash)
        assert details["shards_opened"] == parent["shards_opened"] > 0
    core.find(identity=ids["symbol"])
    following = _retrieval_log(core)[-1]
    assert following["event_type"] == "RETRIEVAL_QUERY" and following["details"]["parent_invocation_id"] is None


def test_inner_lookup_timeout_is_not_absence_and_is_not_cached(tmp_path):
    from types import SimpleNamespace
    from appsec_review.jobs.job_inference_security_review.teams import ReviewContext

    runs, ids = _fixture(tmp_path)
    # The outer excerpt deadline check passes; the nested point lookup crosses its deadline.
    ticks = iter((0.0, 0.0, 0.0, 3.0))
    core = RetrievalCore(runs, RUN_ID, limits=RetrievalLimits(timeout_ms=1), clock=lambda: next(ticks, 3.0))
    response = core.read_excerpt(identity=ids["file"])
    assert response["status"] == "timeout" and response["results"] == []
    assert not any("not found" in gap for gap in response["coverage_gaps"])
    assert any("execution-time" in gap for gap in response["coverage_gaps"])
    child, parent = _retrieval_log(core)[-2:]
    assert child["event_type"] == "RETRIEVAL_SUBOP_COMPLETED" and parent["event_type"] == "RETRIEVAL_QUERY"
    assert child["details"]["status"] == parent["details"]["status"] == "timeout"
    assert parent["details"]["shards_candidate"] == sum(
        len(core.indexes.get(idx, ())) for idx in core_mod._EXCERPT_INDEX_HINTS["source_file"]
    )

    ticks = iter((0.0, 3.0))
    ctx = SimpleNamespace(core=core, _lock=threading.Lock(), _resolves={})
    assert not ReviewContext.resolves(ctx, ids["file"])
    assert ctx._resolves == {}
    assert ReviewContext.resolves(ctx, ids["file"])
    assert ctx._resolves == {ids["file"]: True}
    for record in _retrieval_log(core)[-2:]:
        assert (record["job_id"], record["details"]["caller_kind"]) == (
            "job_inference_security_review", "identity_resolution")


def test_mcp_core_parity_schema_serialization_and_live_stdio_smoke(tmp_path: Path) -> None:
    runs, ids = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    adapter = RetrievalMcpAdapter(core)
    assert {item["name"] for item in TOOLS} == {
        "search", "find", "read_excerpt", "trace", "resolve_evidence", "coverage",
        "query_artifacts", "query_build_security", "query_ci_configuration", "query_codeql",
        "query_change_context", "query_hotspots", "query_precomputed", "query_observations",
        "query_dataset_inventory", "query_code_graph", "query_debug_symbols", "query_syntax",
        "list_codeql_databases", "query_codeql_neighborhood",
        "query_cfg_function", "query_guard_dominators", "query_cpg_slice", "query_call_paths",
        "query_threat_boundaries", "query_owasp_gaps", "query_doc_drift", "query_engineering_signals",
        "query_sca_reachability", "query_sanitizer_readiness",
        "query_input_routes", "query_owasp_workbench"}
    codeql = adapter.call("query_codeql", {"language": "cpp", "source_language": "C++",
                                            "build_unit": "native-main", "path": "src/auth.c"})
    assert [item["name"] for item in codeql["results"]] == ["cpp/unsafe-strcat"]
    via_mcp = adapter.call("find", {"identity": ids["symbol"]})
    direct = core.find(identity=ids["symbol"])
    assert {key: value for key, value in via_mcp.items() if key != "duration_ms"} == {
        key: value for key, value in direct.items() if key != "duration_ms"}
    requests = [
        ("search", {"query": "authenticate"}), ("find", {"identity": ids["symbol"]}),
        ("read_excerpt", {"identity": ids["symbol"]}), ("trace", {"identity": ids["observation"]}),
        ("resolve_evidence", {"identity": ids["observation"]}), ("coverage", {}),
        ("query_artifacts", {}), ("query_build_security", {}), ("query_codeql", {"language": "cpp"}),
        ("query_hotspots", {"scope": "file"}),
        ("query_precomputed", {"query_set": "symbol_links", "subject": ids["symbol"]}),
        ("query_owasp_workbench", {}),
    ]
    log_path = runs / RUN_ID / "data" / "logs" / "pipeline.jsonl"
    before_transport = log_path.read_bytes()
    process = subprocess.Popen(
        [sys.executable, "-m", "appsec_review.mcp.stdio", "--runs-dir", str(runs), "--run-id", RUN_ID],
        cwd=Path(__file__).parents[1], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, env={**os.environ, "PYTHONPATH": str(Path(__file__).parents[1] / "src")},
    )
    payload = "".join(json.dumps({"jsonrpc": "2.0", "id": number, "method": "tools/call",
                                   "params": {"name": name, "arguments": arguments}}) + "\n"
                      for number, (name, arguments) in enumerate(requests, 1))
    stdout, stderr = process.communicate(payload, timeout=20)
    assert process.returncode == 0, stderr
    responses = [json.loads(line) for line in stdout.splitlines()]
    assert len(responses) == 12
    assert all(item["result"]["structuredContent"]["run_id"] == RUN_ID for item in responses)
    assert log_path.read_bytes() == before_transport
    records = [json.loads(line) for line in (
        runs / RUN_ID / "data" / "logs" / "pipeline.jsonl").read_text(encoding="utf-8").splitlines()]
    completed = [item for item in records if item["event_type"] == "MCP_TOOL_COMPLETED"]
    assert len(completed) == 2  # Direct application calls audit; the operator transport only reads.
    assert len({item["details"]["mcp_invocation_id"] for item in completed}) == 2
    children = [item for item in records if item["event_type"] == "RETRIEVAL_SUBOP_COMPLETED"]
    assert children and all(item["details"]["parent_invocation_id"] for item in children)


def _builder_fixture(tmp_path: Path) -> tuple[IndexBuilder, str, str]:
    snapshot = "s" * 64
    source = LogicalIdentity.derive(EntityKind.EXECUTABLE, snapshot, {"native": "server"}).value
    action = LogicalIdentity.derive(EntityKind.BUILD_ACTION, snapshot, {"native": "link:1"}).value
    builder = IndexBuilder(tmp_path / "shard.sqlite", name="artifacts", fingerprint="f" * 64,
                           target_snapshot=snapshot)
    return builder, source, action


def test_builder_merges_repeated_relations_deterministically(tmp_path: Path) -> None:
    import sqlite3

    builder, source, action = _builder_fixture(tmp_path)
    weak = RelationRecord(RelationKind.GENERATED_FROM, source, action, False, 0.5, "heuristic", {"n": 1})
    strong = RelationRecord(RelationKind.GENERATED_FROM, source, action, False, 0.75, "heuristic", {"n": 2})
    for relation in (weak, strong, weak):
        builder.add_relation(relation)
    builder.build()
    database = sqlite3.connect(builder.path)
    try:
        assert database.execute("SELECT relation_id, confidence, payload_json FROM relations").fetchall() == [
            (strong.relation_id, 0.75, '{"n": 2}')]
        metadata = dict(database.execute("SELECT key, value FROM metadata"))
    finally:
        database.close()
    assert metadata["relation_duplicates_merged"] == "2"
    assert json.loads(metadata["relation_kind_counts"]) == {RelationKind.GENERATED_FROM.value: 1}


def test_builder_collapses_identical_entities_and_rejects_conflicting_ones(tmp_path: Path) -> None:
    builder, source, _ = _builder_fixture(tmp_path)
    entity = EntityRecord(LogicalIdentity.parse(source), "server", "server", "", {"kind": "elf"})
    builder.add_entity(entity)
    builder.add_entity(entity)
    assert (builder.collapsed_identical_records, builder.entity_count) == (0, 0)
    builder.build()
    # Producers publish the collapse instead of reporting the raw record count as the entity count.
    assert (builder.collapsed_identical_records, builder.entity_count) == (1, 1)
    conflicting, _, _ = _builder_fixture(tmp_path / "conflict")
    conflicting.add_entity(entity)
    conflicting.add_entity(EntityRecord(LogicalIdentity.parse(source), "server", "server", "", {"kind": "pe"}))
    with pytest.raises(ValueError, match="conflicting entities"):
        conflicting.build()
    assert not conflicting.path.exists()


def test_builder_reuses_identical_shard_without_replacing_it(tmp_path: Path) -> None:
    builder, source, _ = _builder_fixture(tmp_path)
    builder.add_entity(EntityRecord(LogicalIdentity.parse(source), "server", "server", "", {"kind": "elf"}))
    builder.add_coverage("artifacts", "partial", "missing symbols")
    digest = builder.build()
    before = builder.path.stat()
    contents = builder.path.read_bytes()

    assert builder.build() == digest
    assert builder.path.read_bytes() == contents
    assert builder.path.stat().st_ino == before.st_ino
    assert builder.path.stat().st_mtime_ns == before.st_mtime_ns
    assert list(tmp_path.iterdir()) == [builder.path]


@pytest.mark.parametrize("change", ["entity", "relation", "coverage", "fingerprint", "snapshot", "corrupt"])
def test_builder_rejects_different_or_corrupt_existing_shard(tmp_path: Path, change: str) -> None:
    builder, source, action = _builder_fixture(tmp_path)
    builder.build()
    if change == "entity":
        builder.add_entity(EntityRecord(LogicalIdentity.parse(source), "server", "server", "", {}))
    elif change == "relation":
        builder.add_relation(RelationRecord(RelationKind.GENERATED_FROM, source, action, True, 1.0))
    elif change == "coverage":
        builder.add_coverage("artifacts", "unavailable", "missing")
    elif change == "fingerprint":
        builder.fingerprint = "e" * 64
    elif change == "snapshot":
        builder.target_snapshot = "t" * 64
    else:
        builder.path.chmod(0o644)
        builder.path.write_bytes(b"corrupt")
    before = builder.path.read_bytes()
    with pytest.raises(ValueError, match="immutable index shard"):
        builder.build()
    assert builder.path.read_bytes() == before
    assert list(tmp_path.iterdir()) == [builder.path]


@pytest.mark.parametrize("dangling", [False, True])
def test_builder_rejects_existing_symlink(tmp_path: Path, dangling: bool) -> None:
    builder, _, _ = _builder_fixture(tmp_path)
    builder.build()
    target = tmp_path / "other.sqlite"
    builder.path.rename(target)
    try:
        builder.path.symlink_to(target)
    except OSError as exc:
        pytest.skip(f"symlinks unavailable: {exc}")
    contents = target.read_bytes()
    if dangling:
        target.unlink()
    with pytest.raises(ValueError, match="immutable index shard"):
        builder.build()
    assert builder.path.is_symlink()
    if not dangling:
        assert target.read_bytes() == contents


@pytest.mark.parametrize("conflicting", [False, True])
def test_builder_concurrent_publication_never_overwrites(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, conflicting: bool) -> None:
    builders = [_builder_fixture(tmp_path)[0] for _ in range(2)]
    if conflicting:
        builders[1].add_coverage("artifacts", "partial", "missing symbols")
    barrier = threading.Barrier(2)
    real_link = os.link

    def publish(source, destination):
        barrier.wait(timeout=10)
        return real_link(source, destination)

    monkeypatch.setattr("appsec_review.retrieval.index.os.link", publish)
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(builder.build) for builder in builders]
        results, errors = [], []
        for future in futures:
            try:
                results.append(future.result())
            except ValueError as exc:
                errors.append(str(exc))
    assert len(errors) == int(conflicting)
    assert all("immutable index shard" in error for error in errors)
    assert set(results) == {file_sha256(builders[0].path)}
    assert list(tmp_path.iterdir()) == [builders[0].path]
    with sqlite3.connect(builders[0].path) as database:
        assert database.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def test_builder_removes_only_its_own_temporary_files_after_failure(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    builder, _, _ = _builder_fixture(tmp_path)
    abandoned = tmp_path / "shard.sqlite.building"
    abandoned.write_bytes(b"another writer")
    real_connect = sqlite3.connect

    def fail_connection(path):
        Path(path).write_bytes(b"incomplete database")
        raise sqlite3.OperationalError("injected connection failure")

    monkeypatch.setattr("appsec_review.retrieval.index.sqlite3.connect", fail_connection)
    with pytest.raises(sqlite3.OperationalError, match="injected"):
        builder.build()
    assert not builder.path.exists()
    assert list(tmp_path.iterdir()) == [abandoned]
    assert abandoned.read_bytes() == b"another writer"
    monkeypatch.setattr("appsec_review.retrieval.index.sqlite3.connect", real_connect)
    assert builder.build() == file_sha256(builder.path)


def test_builder_does_not_publish_after_link_failure(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    builder, _, _ = _builder_fixture(tmp_path)

    def fail_publish(source, destination):
        raise OSError("injected publication failure")

    monkeypatch.setattr("appsec_review.retrieval.index.os.link", fail_publish)
    with pytest.raises(OSError, match="injected publication"):
        builder.build()
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("engine", ["analyze", "tidy"])
def test_safe_common_admits_the_clang_static_execution_receipt_namespace(engine: str) -> None:
    """Run 2026-11-17-0004: both review lanes failed with ``RetrievalIntegrityError`` because every clang
    observation cites its container receipt at ``data/clang-static/<scope>/<engine>/execution.json``, a
    run-owned namespace the job declares (``data/clang-static/**``) that the allowlist never admitted."""
    from appsec_review.retrieval.core import RetrievalCore, RetrievalIntegrityError

    def common(execution_path: str) -> dict:
        digest = "ab" * 32
        return {
            "schema": "appsec-review/observation/1", "observation_class": "source_sast", "record_kind": "finding",
            "scanner": "clang-static-analyzer", "rule_id": "core.DivideZero",
            "reported_severity": {"value": "high", "native": "warning", "basis": "adapter", "rule": "core.DivideZero"},
            "gap_ids": [], "payload_schema": "appsec-review/clang-static-output/1",
            "evidence_refs": [{
                "schema": "appsec-review/native-result-reference/1", "parser_identity": "clang-static-adapter/5",
                "complete": True, "artifact": {"path": f"data/shared/objects/{digest}", "sha256": digest, "size_bytes": 3},
                "selector": {"kind": "json_pointer", "value": "/diagnostics/0"},
                "execution_reference": {"path": execution_path, "sha256": digest, "size_bytes": 3},
                "retention_receipt": {"path": "data/jobs/job_clang_static_analysis/attempts/attempt_0001/shared/"
                                              f"native-output/{digest}.json", "sha256": digest, "size_bytes": 3},
            }],
        }

    for allowed in (
        f"data/clang-static/cpp-scope-5c9dd92ac763111dd84a014f/{engine}/execution.json",
        f"jobs/job_clang_static_analysis/cpp-scope-1/attempt_0001/out/clang_static_observations/{engine}/execution.json",
    ):
        admitted = RetrievalCore._safe_common(common(allowed))
        assert admitted["evidence_refs"][0]["execution_reference"]["path"].endswith(f"/{engine}/execution.json")
    for stray in (f"other/clang-static/{engine}/execution.json",
                  f"artifacts/clang-static/{engine}/execution.json",
                  f"scratch/{engine}/execution.json"):
        with pytest.raises(RetrievalIntegrityError, match="outside its allowed namespace"):
            RetrievalCore._safe_common(common(stray))

def test_domain_tool_declares_shards_candidate_and_cross_instance_indexes_equality(tmp_path: Path) -> None:
    from appsec_review.retrieval._query_work import _QUERY, _QueryWork
    from appsec_review.retrieval.core import RetrievalCore

    runs, _ = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    core.query_codeql()
    core.query_cpg_slice(function_name="authenticate")
    log_path = core.run_root / "data" / "logs" / "pipeline.jsonl"
    records = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]

    codeql_event = next(
        e["details"] for e in reversed(records)
        if e["event_type"] == "RETRIEVAL_QUERY" and e["details"]["mcp_tool"] == "query_codeql"
    )
    cpg_event = next(
        e["details"] for e in reversed(records)
        if e["event_type"] == "RETRIEVAL_QUERY" and e["details"]["mcp_tool"] == "query_cpg_slice"
    )
    assert len(core.indexes["observations"]) == 3
    assert codeql_event["shards_candidate"] == 3
    assert len(core.indexes["analysis"]) == 1
    assert cpg_event["shards_candidate"] == 1

    # Cloned index mapping (equal by value, distinct dict identity) still tracks shard consideration.
    cloned_indexes = {name: entries for name, entries in core.indexes.items()}
    assert cloned_indexes == core.indexes and cloned_indexes is not core.indexes
    work = _QueryWork(tool="find", request_hash="0" * 64, started=0.0, indexes=cloned_indexes)
    token = _QUERY.set(work)
    try:
        entries = core.indexes["observations"]
        assert len(entries) == 3
        db = core._database(core.indexes["analysis"][0], core.clock() + 10.0)
        db.close()
    finally:
        _QUERY.reset(token)
    assert work.shards_candidate == 4


def test_default_retrieval_limits_do_not_truncate_excerpts_or_responses(tmp_path: Path, monkeypatch) -> None:
    from appsec_review.retrieval.core import RetrievalCore, RetrievalLimits
    from appsec_review.retrieval.source_resolution import MAX_SOURCE_BYTES

    assert MAX_SOURCE_BYTES == 16 * 1024 * 1024
    runs, ids = _fixture(tmp_path)
    default_core = RetrievalCore(runs, RUN_ID)
    assert default_core.limits.max_response_bytes is None
    assert default_core.limits.max_excerpt_bytes is None

    # 80 KiB source excerpt (> former 64 KiB max_excerpt_bytes) is returned untruncated by default:
    padded_bytes = ("int authenticate(char *token) {\n" + ("  /* " + ("w" * 45_000) + " */\n") * 2 + "  return 1;\n}\n").encode("utf-8")
    monkeypatch.setattr(default_core, "_source_data", lambda _loc: padded_bytes)

    excerpt_env = default_core.read_excerpt(identity=ids["symbol"], context_lines=5)
    assert excerpt_env["truncated"] is False
    assert excerpt_env["results"][0]["excerpt_truncated"] is False
    assert len(excerpt_env["results"][0]["excerpt"].encode("utf-8")) > 80_000

    # Large response envelope (> former 256 KiB max_response_bytes) preserves all rows when uncapped:
    big_rows = [{"idx": idx, "blob": "q" * 4000} for idx in range(80)]
    env = default_core._envelope(tool="search", results=list(big_rows), gaps=(), started=0.0, request_hash="0" * 64)
    assert env["truncated"] is False and len(env["results"]) == 80

    # Explicit integer limits still enforce truncation when a caller configures them:
    capped_core = RetrievalCore(runs, RUN_ID, limits=RetrievalLimits(max_response_bytes=4096, max_excerpt_bytes=512))
    monkeypatch.setattr(capped_core, "_source_data", lambda _loc: padded_bytes)
    capped_excerpt = capped_core.read_excerpt(identity=ids["symbol"], context_lines=5)
    assert capped_excerpt["results"][0]["excerpt_truncated"] is True
    assert len(capped_excerpt["results"][0]["excerpt"].encode("utf-8")) <= 512


def test_index_builder_requires_producer_location_mapping_and_sanitizes_interchange_paths(tmp_path: Path) -> None:
    snapshot = "target-sha256:" + "1" * 64
    bad_loc = SourceLocation(
        snapshot, "src/auth.c", "a" * 64, 0, 10, 1, 1, 1, 1,
        None, "exact-path", 1.0,  # type: ignore[arg-type]
    )
    ent = EntityRecord(
        LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, snapshot, {"native": "bad:1"}),
        "bad:1", "bad", "bad", {"tool": "infer"}, bad_loc,
    )
    builder = IndexBuilder(tmp_path / "batch.sqlite", name="observations", fingerprint="b" * 64, target_snapshot=snapshot)
    builder.add_entity(ent)
    builder.add_coverage("infer", "complete")
    with pytest.raises(ValueError, match="producer_location must be a mapping"):
        builder.build()

    stream_builder = IndexBuilder(tmp_path / "stream.sqlite", name="observations", fingerprint="c" * 64, target_snapshot=snapshot)
    stream_builder.add_entities([ent])
    stream_builder.add_coverage("infer", "complete")
    with pytest.raises(ValueError, match="producer_location must be a mapping"):
        stream_builder.build()

    descriptor = {
        "path": "jobs/job_cpp_compiled_analysis/default/current/out/infer_observations/shard.sqlite",
        "sha256": "b" * 64,
        "size_bytes": 4096,
    }
    assert sanitize_producer_data({"artifact": descriptor}) == {"artifact": descriptor}
def test_warm_shard_digests_prevents_concurrent_inventory_rehashing_and_detects_in_place_mutation(
    tmp_path: Path, monkeypatch
) -> None:
    import appsec_review.storage.validation as validation_mod
    from appsec_review.storage.shared import PublicationThreadPoolExecutor
    from appsec_review.storage.validation import validation_scope

    runs, _ = _fixture(tmp_path)
    run_root = (runs / RUN_ID).resolve()

    # Outside validation_scope, warm_shard_digests is a strict no-op:
    unscoped = RetrievalCore(runs, RUN_ID)
    unscoped.warm_shard_digests()
    assert all(c.snapshot is None for c in unscoped._shard_cache.values())

    shard_hash_calls: list[str] = []
    real_sha = validation_mod.file_sha256

    def counting_sha(path: Path) -> str:
        if path.suffix == ".sqlite":
            shard_hash_calls.append(path.name)
        return real_sha(path)

    monkeypatch.setattr(validation_mod, "file_sha256", counting_sha)

    with validation_scope(run_root):
        core = RetrievalCore(runs, RUN_ID, limits=RetrievalLimits(timeout_ms=10_000))
        shard_hash_calls.clear()
        core.warm_shard_digests(max_workers=4)
        # All admitted shards already had digests verified during load_verified_manifest in this scope:
        assert shard_hash_calls == []
        assert all(
            c.snapshot is not None and c.snapshot.kind_counts is not None
            for c in core._shard_cache.values()
        )

        names = tuple(sorted(core.indexes))
        with PublicationThreadPoolExecutor(max_workers=8) as pool:
            inventories = list(pool.map(lambda _: core.dataset_inventory(names), range(8)))
        assert shard_hash_calls == []
        assert all(inv == inventories[0] for inv in inventories[1:])

        # In-place mutation with restored (atime_ns, mtime_ns) updates st_ctime_ns and fails closed:
        first_shard = next(shard for group in core.indexes.values() for shard in group)
        shard_file = run_root / first_shard["relative_path"]
        os.chmod(shard_file, 0o644)
        orig_stat = shard_file.stat()
        with shard_file.open("r+b") as fh:
            fh.seek(24)
            byte = fh.read(1)
            fh.seek(24)
            fh.write(bytes([byte[0] ^ 0xFF]))
        os.utime(shard_file, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))
        from appsec_review.retrieval.core import RetrievalIntegrityError
        with pytest.raises(RetrievalIntegrityError, match="integrity mismatch"):
            core.dataset_inventory(names)


@pytest.mark.parametrize("query", [
    {"path": "src/auth.c"}, {"path": "src/auth.c", "kind": "ast_node"}, {"kind": "ast_node"},
    {"kind": "symbol", "indexes": ["analysis"]},
], ids=["path", "path-kind", "kind", "kind-index"])
def test_find_pages_continue_after_the_last_row(tmp_path, monkeypatch, query):
    runs, _ = _fixture(tmp_path, duplicate_symbol=True)
    with RetrievalCore(runs, RUN_ID) as core:
        def keys(response):
            assert response["status"] == "ok"
            return [(row["identity"], row["index"], row["shard_id"]) for row in response["results"]]

        whole = keys(core.find(**query, limit=100))
        assert len(whole) >= 2 and whole == sorted(whole)
        shards = sum(len(core.indexes[name]) for name in query.get("indexes", core.indexes))
        read = []
        entity = core._entity
        monkeypatch.setattr(core, "_entity", lambda *args, **kwargs: read.append(1) or entity(*args, **kwargs))
        paged, cursor = [], None
        for _ in whole:
            read.clear()
            page = core.find(**query, limit=1, cursor=cursor)
            paged += keys(page)
            assert len(read) <= 3 * shards
            cursor = page["pagination"]["next_cursor"]
        assert (paged, cursor) == (whole, None)


@pytest.mark.parametrize("text", [
    "-----BEGIN RSA PRIVATE KEY-----", "aUTHORIZATION : Negotiate abc", "X-Api-Key: abcdefgh",
    "BEARER abcdefghijklmnop", "ftp://user:pass@host", "sk_" + "live_abcdefghijkl", "sk-" + "a" * 20,
    "gho_" + "a" * 20, "github_pat_" + "a" * 20, "glpat-" + "a" * 16, "AKIA" + "A" * 16, "ASIA" + "1" * 16,
    "xoxb-" + "1" * 16, "AIza" + "a" * 35, "npm_" + "a" * 30, "pypi-" + "a" * 32,
    "eyJ" + "a" * 10 + ".eyJ" + "b" * 10 + "." + "c" * 10,
    *(f"my_{word}=abcdef" for word in (
        "password", "PASSWD", "pwd", "api_key", "apikey", "client-secret", "refresh_token",
        "Private-Key", "secretkey", "access_key", "AccessKey", "connection-string", "ConnectionString")),
    "acce\u017f\u017fkey=abcdef",  # A long s matches "s" when case is ignored.
])
def test_the_quick_look_for_secrets_never_hides_a_match(text: str) -> None:
    assert sanitize_producer_data(f"x {text} y") == "<redacted>"
    assert sanitize_producer_data("std::map<int, Item> items; // no value here") != "<redacted>"
