import sqlite3
"""CodeQL's Python normalizer feeds build-unit coverage through immutable scope summaries and handoffs."""

from copy import copy, deepcopy
from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config import ToolCapabilityConfig, load_config
from appsec_review.config.assurance import ReviewPolicy
from appsec_review.jobs.job_codeql_analysis import job as codeql
from appsec_review.jobs.job_codeql_analysis.planning import CodeQLPlan, CodeQLScope, PLAN_SCHEMA, SCOPE_SCHEMA
from appsec_review.jobs.job_review_data_indexing.job import JOB_ID, PRODUCES, PRODUCT_SETS, build_job
from appsec_review.observability import EventLog
from appsec_review.retrieval import EntityKind
from appsec_review.runtime import JobContext, UnitContext
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from appsec_review.storage.shared import SharedArtifacts, publication_scope_for_owner, reference
from tests.handoff_fixture import _freeze_configuration, write_fixture_handoff
from tests.unit.job_codeql_analysis.test_handlers import _make_unit
from tests.unit.job_review_data_indexing.test_audit_semantics import SNAPSHOT, _entity, _shard


CODEQL = "job_codeql_analysis"
REPO_ROOT = Path(__file__).resolve().parents[3]


def _case(tmp_path, monkeypatch, *, build_unit="u1", mutation=None, succeeded=False, immutable=True,
          captured=None):
    producer = _make_unit(tmp_path, fp=SNAPSHOT)
    producer.unit_id = "execution.scopes"
    run = producer.job.run_root
    resolved_sha, _ = _freeze_configuration(run, CODEQL)
    producer.job.attempt_id = "attempt_0001"
    producer.job.config.job_id = CODEQL
    settings = producer.job.config.typed_settings
    producer.job.config.typed_settings = replace(
        settings, concurrency=1, threads=1, ram_mb=2048, preinstalled_runtimes=(),
        languages={**settings.languages, "python": replace(
            settings.languages["python"], additional_queries=(), custom_queries=())},
        export_queries=replace(settings.export_queries, enabled=False))
    producer.job.orchestration = {"system": "unit", "run_id": "codeql-scope-binding"}

    source = producer.job.target_root / "app.py"
    source.write_text("value = 1\n")
    scope = CodeQLScope(SCOPE_SCHEMA, "opaque-scope-1729", "python", ("Python",), "none", ".",
                        ({"path": "app.py", "sha256": file_sha256(source), "size_bytes": source.stat().st_size},),
                        build_unit, None, "inert-environment", False)
    receipt = {"build_unit_id": build_unit}
    if captured is not None:
        database = "jobs/job_language_build/default/current/out/databases/u1"
        scope = replace(scope, mode="imported", build_unit_id=None, external_database_id="u1",
                        external_database_path=captured)
        receipt.update(family="python", terminal_status="SUCCEEDED",
                       captured_codeql_database={"language": "python", "run_database_path": database})
    query = {
        "scope": asdict(scope),
        "database_identity": "d" * 64, "query_identity": "e" * 64,
        "terminal_status": "SUCCEEDED" if succeeded else "FAILED", "gaps": [] if succeeded else ["query failed"],
        "argv": ["not-for-the-domain-payload"], "stdout": "private engine output",
    }
    if succeeded:
        sarif = run / "data/codeql/scopes/opaque-scope-1729/queries/security/results.sarif"
        atomic_json(sarif, {"version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": "fixture"}}, "results": [{
                "ruleId": "py/fixture", "message": {"text": "inert observation"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": "app.py"},
                    "region": {"startLine": 1, "endLine": 1, "startColumn": 1, "endColumn": 6}}}],
            }],
        }]})
        execution = sarif.parent / "executions/query/receipt.json"
        atomic_json(execution, {"status": "SUCCEEDED", "fixture": "no engine was executed"})
        query.update(sarif=reference(run, sarif), query_execution=reference(run, execution))

    plan_path = producer.job.attempt_root / "out" / "codeql_plan_and_summary" / "plan.json"
    atomic_json(plan_path, CodeQLPlan(PLAN_SCHEMA, SNAPSHOT, ("python",), (scope,), (), ()).as_dict())
    producer._stored["plan.inventory"] = {"plan": reference(run, plan_path)}

    lb_inst = run / "jobs/job_language_build/default"
    lb_attempt = lb_inst / "attempt_0001"
    build_path = lb_attempt / "out/language_build_receipts/accepted-language-builds.json"
    atomic_json(build_path, {"schema": "appsec-review/language-build-handoff/2",
                            "source_fingerprint": SNAPSHOT, "receipts": [receipt]})
    write_instance_status(lb_attempt, run_id=run.name, job_id="job_language_build", instance="default",
                          attempt_id="attempt_0001", terminal_status="SUCCEEDED", source_fingerprint=SNAPSHOT, started_at="2026-04-07T00:00:00Z", completed_at="2026-04-07T00:00:01Z", duration_ms=1000)
    flip_current_symlink(lb_inst, "attempt_0001")

    monkeypatch.setattr(codeql, "_database_isolated", lambda unit, sc, receipts: {
        "scope": asdict(sc), "database_identity": "d" * 64, "terminal_status": "SUCCEEDED", "gaps": []})
    monkeypatch.setattr(codeql, "_query_one", lambda unit, database, profile: {**query, "query_profile": profile})
    execute = next(unit for unit in codeql.build_job().units if unit.unit_id == "execution.scopes")
    owner = SharedArtifacts.for_job(producer.job)
    with publication_scope_for_owner(owner):
        execution_output = execute.handler(producer)
    normalized, = execution_output["scopes"]
    actual_shard = normalized["index_identity"]
    assert "scope_id" not in actual_shard["producer"]
    assert "build_unit_id" not in actual_shard["producer"]

    orig_payload_path = run / execution_output["artifact"]["path"]
    if mutation not in {None, "tamper", "member", "missing"} and "artifact" in execution_output:
        payload = json.loads(orig_payload_path.read_text())
        admitted = payload["scopes"][0]
        if mutation == "hash":
            admitted["index_identity"]["sha256"] = "0" * 64
        elif mutation == "path":
            admitted["index_identity"]["relative_path"] = "data/indices/observations/foreign.sqlite"
        elif mutation == "bad_scope":
            admitted["scope"] = "not-a-mapping"
        orig_payload_path.parent.chmod(0o755)
        orig_payload_path.chmod(0o644)
        orig_payload_path.unlink()
        payload_path = orig_payload_path.with_name(
            f"execution-result-{hashlib.sha256(canonical_json(payload)).hexdigest()}.json")
        atomic_json(payload_path, payload)
        execution_output["artifact"] = reference(run, payload_path)

    if mutation == "missing":
        orig_payload_path.parent.chmod(0o755)
        orig_payload_path.chmod(0o644)
        orig_payload_path.unlink()
        execution_output.pop("artifact", None)

    path = run / f"data/jobs/{CODEQL}/attempts/attempt_0001/handoff.json"
    write_fixture_handoff(run, path, {
        "job_id": CODEQL, "attempt_id": "attempt_0001",
        "source_fingerprint": SNAPSHOT,
        "completion_status": "COMPLETED_WITH_GAPS",
        "artifacts": [normalized["index"], *([execution_output["artifact"]] if "artifact" in execution_output else [])],
        "outputs": {"execution.scopes": {k: v for k, v in execution_output.items() if k != "scopes"}},
    })
    atomic_json(path.parent.parent.parent / "latest.json", {
        "handoff_path": path.relative_to(run).as_posix(), "handoff_sha256": file_sha256(path)})

    if immutable:
        write_instance_status(producer.job.attempt_root, run_id=run.name, job_id=CODEQL, instance="default",
                              attempt_id="attempt_0001", terminal_status="COMPLETED_WITH_GAPS",
                              source_fingerprint=SNAPSHOT, started_at="2026-04-07T00:00:00Z", completed_at="2026-04-07T00:00:01Z", duration_ms=1000)
        atomic_json(producer.job.attempt_root / "result.json", json.loads(path.read_text()))
        flip_current_symlink(producer.job.attempt_root.parent, "attempt_0001")

    catalog = _shard(run, "build", "catalog-units", "job_target_catalog",
                     [_entity(EntityKind.BUILD_ACTION, u, {"build_unit_id": u}) for u in ("u1", "u2")])
    document = run / "data/inputs-fixture.json"
    atomic_json(document, {
        "target_snapshot": SNAPSHOT, "shards": [catalog, actual_shard], "restored_shards": [],
        "registry_jobs": [CODEQL, JOB_ID], "registered_jobs": [CODEQL, JOB_ID],
        "handoffs": {CODEQL: {"sha256": file_sha256(path)}}, "consumes": {JOB_ID: [CODEQL]},
    })
    inventory = run / "data/inventory-fixture.json"
    atomic_json(inventory, {"rows": []})
    outputs = {
        "load.accepted_inputs": {"artifact": {"path": document.relative_to(run).as_posix(),
                                             "sha256": file_sha256(document)}},
        "links.cross_domain": {"links": []},
        "fts.image_validation": {"artifact": {"path": document.relative_to(run).as_posix(),
                                              "sha256": file_sha256(document)}},
        "audit.inventory": {"artifact": {"path": inventory.relative_to(run).as_posix(),
                                         "sha256": file_sha256(inventory)}},
        **{f"precompute.{name}": {"query_set": name, "status": "unavailable", "gaps": [], "counts": {},
                                  "index_identity": {"name": "precomputed", "shard_id": f"qs-{name}",
                                                     "sha256": "5" * 64, "fingerprint": "6" * 64,
                                                     "schema": "appsec-review/retrieval-index/2"}}
           for name in PRODUCT_SETS},
    }
    idx_attempt = run / f"jobs/{JOB_ID}/default/attempt_0001"
    task_root = idx_attempt / "coverage" / "matrix"
    task_root.mkdir(parents=True, exist_ok=True)
    cfg = load_config(REPO_ROOT / "appsec-review.toml")
    job_ctx = JobContext(
        run_id=run.name,
        attempt_id="attempt_0001",
        trigger="unit",
        repository_root=REPO_ROOT,
        run_root=run,
        attempt_root=idx_attempt,
        metadata_root=tmp_path / "meta",
        orchestration={"system": "unit", "run_id": "idx-coverage"},
        config=cfg.job(JOB_ID),
        events=EventLog(idx_attempt / "events.jsonl"),
        tools=ToolCapabilityConfig(),
        target_root=producer.job.target_root,
        source_fingerprint=SNAPSHOT,
        review_policy=ReviewPolicy(),
        produces=PRODUCES,
    )
    extra = SimpleNamespace(producer_fixture=producer, execution_output=execution_output)
    context = UnitContext(job_ctx, "matrix.coverage", "matrix", "coverage", task_root, outputs)
    if mutation == "tamper" and "artifact" in execution_output:
        p = run / execution_output["artifact"]["path"]
        p.parent.chmod(0o755)
        p.chmod(0o644)
        p.write_text("{corrupt")
    if mutation == "member":
        m = run / actual_shard["relative_path"]
        m.parent.chmod(0o755)
        m.chmod(0o644)
        m.write_bytes(b"changed member")
    return context, normalized, extra


def _coverage(context):
    unit = next(unit for unit in build_job().units if unit.unit_id == "matrix.coverage")
    output = unit.handler(context)
    return json.loads((context.job.run_root / output["artifact"]["path"]).read_text())


@pytest.mark.parametrize("build_unit", ["u1", "u2"])
def test_real_normalizer_failure_is_bound_to_exact_admitted_build_unit(tmp_path, monkeypatch, build_unit):
    context, normalized, _ = _case(tmp_path, monkeypatch, build_unit=build_unit)
    result = _coverage(context)
    cells = {row["build_unit_id"]: row["lanes"]["codeql"] for row in result["build_units"]}
    selected = cells[build_unit]
    assert selected["count"] == 1
    assert selected["state"] == "unavailable"
    assert selected["shards"] == [normalized["index_identity"]["shard_id"]]
    assert any("query failed" in gap for gap in selected["gaps"])
    assert cells["u2" if build_unit == "u1" else "u1"]["count"] == 0
    assert "opaque-scope-1729" not in cells


def test_real_successful_normalizer_keeps_complete_unit_coverage(tmp_path, monkeypatch):
    context, normalized, _ = _case(tmp_path, monkeypatch, succeeded=True)
    assert normalized["observation_count"] == 1 and normalized["gaps"] == []
    result = _coverage(context)
    cells = {row["build_unit_id"]: row["lanes"]["codeql"] for row in result["build_units"]}
    assert cells["u1"]["state"] == "complete" and cells["u1"]["count"] == 1
    assert cells["u1"]["shards"] == [normalized["index_identity"]["shard_id"]]
    assert cells["u1"]["gaps"] == []
    assert cells["u2"]["count"] == 0


@pytest.mark.parametrize("mutation", ["hash", "path", "bad_scope"])
def test_foreign_or_conflicting_scope_metadata_cannot_bind_a_build_unit(tmp_path, monkeypatch, mutation):
    context, _, _ = _case(tmp_path, monkeypatch, mutation=mutation)
    result = _coverage(context)
    assert all(row["lanes"]["codeql"]["count"] == 0 for row in result["build_units"])
    assert result["languages"][0]["lanes"]["codeql"]["state"] == "unavailable"


def test_source_only_scope_does_not_invent_a_build_unit(tmp_path, monkeypatch):
    context, normalized, _ = _case(tmp_path, monkeypatch, build_unit=None)
    result = _coverage(context)
    assert {row["build_unit_id"] for row in result["build_units"]} == {"u1", "u2"}
    assert all(row["lanes"]["codeql"]["count"] == 0 for row in result["build_units"])
    assert result["languages"][0]["lanes"]["codeql"]["shards"] == [normalized["index_identity"]["shard_id"]]


def test_captured_database_scope_is_bound_to_the_build_that_captured_it(tmp_path, monkeypatch):
    context, normalized, _ = _case(tmp_path, monkeypatch, succeeded=True,
                                   captured="run:jobs/job_language_build/default/current/out/databases/u1")
    cells = {row["build_unit_id"]: row["lanes"]["codeql"] for row in _coverage(context)["build_units"]}
    assert cells["u1"]["state"] == "complete"
    assert cells["u1"]["shards"] == [normalized["index_identity"]["shard_id"]]
    assert set(cells) == {"u1", "u2"} and cells["u2"]["state"] == "unavailable"


def test_codeql_that_ran_without_a_build_unit_is_not_reported_absent(tmp_path, monkeypatch):
    # An operator database may carry the same id as a captured one; only the matching path proves the build.
    context, normalized, _ = _case(tmp_path, monkeypatch, succeeded=True, captured="data/databases/u1")
    for row in _coverage(context)["build_units"]:
        cell = row["lanes"]["codeql"]
        assert (cell["state"], cell["count"], cell["shards"]) == ("partial", 0, [])
        assert "CodeQL ran for python, but no build unit is recorded" in cell["basis"]
        assert cell["unlinked_shards"] == [normalized["index_identity"]["shard_id"]]
        assert cell["basis"] in cell["gaps"]


def test_unsupplied_codeql_handoff_cannot_supply_scope_bindings(tmp_path, monkeypatch):
    context, _, extra = _case(tmp_path, monkeypatch)
    payload_file = context.job.run_root / extra.execution_output["artifact"]["path"]
    payload_file.parent.chmod(0o755)
    payload_file.chmod(0o644)
    payload_file.unlink()
    (context.job.run_root / f"data/jobs/{CODEQL}/latest.json").unlink()
    result = _coverage(context)
    assert all(row["lanes"]["codeql"]["count"] == 0 for row in result["build_units"])


@pytest.mark.parametrize("mutation", ["tamper", "member"])
def test_domain_payload_must_be_pinned_and_unchanged(tmp_path, monkeypatch, mutation):
    context, _, _ = _case(tmp_path, monkeypatch, mutation=mutation)
    with pytest.raises((ValueError, sqlite3.DatabaseError)):
        _coverage(context)


def test_domain_payload_and_member_reads_are_recorded_without_private_data(tmp_path, monkeypatch):
    context, _, extra = _case(tmp_path, monkeypatch)
    _coverage(context)
    ref = extra.execution_output["artifact"]
    payload = json.loads((context.job.run_root / ref["path"]).read_text())
    assert payload["scope_count"] == payload["indexed_scope_count"] == 1
    assert set(payload["scopes"][0]) == {"scope", "terminal_status", "index_identity"}
    assert set(payload["scopes"][0]["scope"]) == {"scope_id", "language", "build_unit_id"}
    assert "not-for-the-domain-payload" not in json.dumps(payload)
    assert "private engine output" not in json.dumps(payload)
    assert extra.execution_output["scopes"][0]["argv"] == ["not-for-the-domain-payload"]


def test_handoff_permission_does_not_grant_domain_payload_permission(tmp_path, monkeypatch):
    context, _, _ = _case(tmp_path, monkeypatch, mutation="missing")
    result = _coverage(context)
    assert all(row["lanes"]["codeql"]["count"] == 0 for row in result["build_units"])


def test_execution_domain_is_immutable_and_attempt_owned(tmp_path, monkeypatch):
    context, _, extra = _case(tmp_path, monkeypatch)
    first = extra.producer_fixture
    run = first.job.run_root
    original = extra.execution_output["artifact"]
    before = (run / original["path"]).read_bytes()
    execute = next(unit for unit in codeql.build_job().units if unit.unit_id == "execution.scopes")

    def publish(producer):
        with publication_scope_for_owner(SharedArtifacts.for_job(producer.job)):
            return execute.handler(producer)

    assert publish(first)["artifact"] == original
    monkeypatch.setattr(codeql, "_query_one", lambda unit, database, profile: {
        "scope": database["scope"], "database_identity": database["database_identity"],
        "query_identity": "f" * 64, "query_profile": profile,
        "terminal_status": "FAILED", "gaps": ["a different query failure"]})
    changed = publish(first)
    assert changed["artifact"]["path"] != original["path"]
    assert (run / original["path"]).read_bytes() == before
    second = copy(first)
    second.job = copy(first.job)
    second.job.attempt_id = "attempt_0002"
    second.job.attempt_root = first.job.attempt_root.with_name(second.job.attempt_id)
    second._stored = deepcopy(first._stored)
    second.output = lambda name: second._stored[name]
    plan = second.job.attempt_root / "out/codeql_plan_and_summary/plan.json"
    atomic_json(plan, json.loads((run / first._stored["plan.inventory"]["plan"]["path"]).read_text()))
    second._stored["plan.inventory"]["plan"] = reference(run, plan)
    output = publish(second)
    assert output["artifact"]["path"].startswith(
        "jobs/job_codeql_analysis/default/attempt_0002/out/codeql_plan_and_summary/")
    assert (run / original["path"]).read_bytes() == before
    assert output["artifact"]["path"] != original["path"]
    id1 = dict(output["scopes"][0]["index_identity"])
    id2 = dict(changed["scopes"][0]["index_identity"])
    assert "attempt_0001" in id2.pop("relative_path")
    assert "attempt_0002" in id1.pop("relative_path")
    assert id1 == id2
