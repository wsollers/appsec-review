from __future__ import annotations

from dataclasses import asdict
import json
import os
from pathlib import Path
import shutil
from types import MappingProxyType, SimpleNamespace
from typing import Any
from collections import Counter
from collections.abc import Mapping

import pytest

from appsec_review.config.assurance import ComponentReleases, ReviewPolicy
from appsec_review.graph.catalog import CATALOG_PATH
from appsec_review.graph.contract import GRAPH_INDEX, Family
from appsec_review.graph.crosscheck import SharedSyntaxCalls
from appsec_review.indexing import matrix
from appsec_review.indexing.inventory import InventoryInputs, build_inventory
from appsec_review.indexing.store import ShardSet, accepted_handoff
from appsec_review.jobs.artifacts import ARTIFACTS_BY_JOB
from appsec_review.jobs.job_code_graph_index import JOB_ID, build_job
from appsec_review.jobs.job_code_graph_index.job import CONSUMES, PRODUCES
from appsec_review.observability import EventLog
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RetrievalCore,
)
from appsec_review.retrieval.index import INDEX_SCHEMA, load_verified_manifest
from appsec_review.review.models import IntegrityError
from appsec_review.runtime.artifacts import (
    GapStreamWriter,
    flip_current_symlink,
    write_instance_status,
)
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.units import UnitContext, split_unit_task_step
from appsec_review.storage import atomic_json, file_sha256
from tests.fixtures.graph.job.builder import (
    FAILED,
    GO,
    NATIVE,
    ROOT,
    SNAPSHOT,
    SYNTHETIC,
    TWIN,
    Staged,
    stage_run,
)

FAMILIES = [family.value for family in Family]
SUCCEEDED_SCOPES = (SYNTHETIC, NATIVE)
UNAVAILABLE_SCOPES = (FAILED, GO)


def _make_job_context(
    staged: Staged,
    *,
    attempt_id: str = "attempt_0001",
    with_releases: bool = True,
    input_manifest_path: Path | None = None,
    input_manifest_sha256: str | None = None,
) -> JobContext:
    attempt_root = staged.run_root / "jobs" / JOB_ID / "default" / attempt_id
    attempt_root.mkdir(parents=True, exist_ok=True)
    metadata_root = staged.run_root / "metadata"
    metadata_root.mkdir(parents=True, exist_ok=True)
    events = EventLog(metadata_root / f"{attempt_id}.events.jsonl")
    policy = (
        staged.config.review_policy
        if with_releases
        else ReviewPolicy(
            releases=ComponentReleases(
                values=MappingProxyType(
                    {"graph_catalog": staged.config.review_policy.releases.values["graph_catalog"]}
                )
            )
        )
    )
    return JobContext(
        run_id=staged.run_id,
        attempt_id=attempt_id,
        trigger="unit_test",
        repository_root=ROOT,
        run_root=staged.run_root,
        attempt_root=attempt_root,
        metadata_root=metadata_root,
        orchestration=MappingProxyType({"driver": "unit"}),
        config=staged.config.job(JOB_ID),
        events=events,
        target_root=staged.target,
        source_fingerprint=SNAPSHOT,
        review_policy=policy,
        resolved_config_sha256=staged.config.resolved_sha256,
        produces=PRODUCES,
        consumes=CONSUMES,
        input_manifest_path=input_manifest_path,
        input_manifest_sha256=input_manifest_sha256,
    )


def _execute_units(
    staged: Staged,
    *,
    job=None,
    attempt_id: str = "attempt_0001",
    with_releases: bool = True,
    input_manifest_path: Path | None = None,
    input_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    active_job = job or build_job()
    ctx = _make_job_context(
        staged,
        attempt_id=attempt_id,
        with_releases=with_releases,
        input_manifest_path=input_manifest_path,
        input_manifest_sha256=input_manifest_sha256,
    )
    for validator in active_job.input_validators:
        validator(ctx, None)
    result = dict(active_job.handler(ctx))
    ctx.close_gap_streams()
    if result.get("status") in {"SUCCEEDED", "COMPLETED_WITH_GAPS", "NOT_APPLICABLE"}:
        if not (ctx.attempt_root / "gaps.jsonl").exists():
            GapStreamWriter(ctx.attempt_root / "gaps.jsonl", job_id=JOB_ID).close()
        atomic_json(ctx.attempt_root / "result.json", result)
        st_payload = write_instance_status(
            ctx.attempt_root,
            run_id=staged.run_id,
            job_id=JOB_ID,
            instance="default",
            attempt_id=attempt_id,
            terminal_status=str(result["status"]),
            source_fingerprint=SNAPSHOT,
            job_config_sha256="0" * 64,
            resolved_config_sha256=staged.config.resolved_sha256,
            started_at="2026-10-12T00:00:00Z",
            completed_at="2026-10-12T00:00:01Z",
            duration_ms=100,
        )
        atomic_json(ctx.attempt_root / "status.json", {**st_payload, "state": "completed"})
    return result


def _publish_unit_handoff(
    staged: Staged, result: dict[str, Any], attempt_id: str = "attempt_0001"
) -> dict[str, Any]:
    """Bind unit output index-manifest into an accepted instance for RetrievalCore/inventory queries."""
    instance_dir = staged.run_root / "jobs" / JOB_ID / "default"
    pub = result["outputs"]["acceptance.publish_handoff"]
    manifest_ref = pub["index_manifest"]
    flip_current_symlink(instance_dir, attempt_id)
    acc = accepted_handoff(staged.run_root, JOB_ID)
    assert acc is not None
    atomic_json(
        staged.run_root / "data" / "indices" / "accepted.json",
        {
            "schema": "appsec-review/accepted-index-set/1",
            "run_id": staged.run_id,
            "target_snapshot": SNAPSHOT,
            "handoff_path": acc.path,
            "handoff_sha256": acc.sha256,
            "manifest_path": manifest_ref["path"],
            "manifest_sha256": manifest_ref["sha256"],
        },
    )
    doc, _ = load_verified_manifest(
        staged.run_root, staged.run_root / manifest_ref["path"], manifest_ref["sha256"]
    )
    return doc


def test_full_unit_pipeline_publishes_shards_cards_scorecard_queries_matrix_and_inventory(
    tmp_path: Path,
) -> None:
    staged = stage_run(tmp_path)
    first = _execute_units(staged, attempt_id="attempt_0001")
    assert first["status"] == "COMPLETED_WITH_GAPS"
    outputs = first["outputs"]

    states = outputs["crosscheck.scopes"]["scopes"][0]["states"]
    assert (states["agree"], states["disagree"]) == (1, 1)
    corr_states = outputs["correlate.scopes"]["scopes"][0]["counts"]["correlation_states"]
    assert corr_states == {"bridged": 1, "partial": 0, "broken": 1}
    assert outputs["correlate.scopes"]["scopes"][0]["scorecard"]["correlation"]["broken"] == 1
    broken = outputs["correlate.scopes"]["scopes"][0]["counts"]["correlation_broken"]
    assert broken["reasons"] == {"source_unmatched": 1} and broken["neither_endpoint"] == 0
    [flows_gap] = [gap for gap in outputs["correlate.scopes"]["scopes"][0]["gaps"] if ":dataflow_path:" in gap]
    assert flows_gap.partition(":dataflow_path: partial: ")[2].startswith(
        "sarif_correlation_broken: 1 of 2 code flows have no graph path")

    counts = outputs["acceptance.publish_handoff"]["counts"]
    assert counts["shards"] == 36 and counts["databases"] == 4
    for telemetry_key in (
        "alternate_cpg_nodes",
        "alternate_cpg_edges",
        "semantic_edges_count",
        "syntactic_fallback_edges_count",
        "entrypoints_linked",
        "reachable_sink_paths_precomputed",
    ):
        assert telemetry_key in counts
        assert isinstance(counts[telemetry_key], int)
    assert counts["alternate_cpg_nodes"] >= 1
    assert counts["alternate_cpg_edges"] >= 1

    document = _publish_unit_handoff(staged, first, "attempt_0001")
    all_graph = [item for item in document["indexes"] if item["name"] == GRAPH_INDEX]
    cards = [item for item in all_graph if item["producer"].get("kind") == "codeql_database"]
    prod_shards = [item for item in all_graph if item["producer"].get("kind") == "producer_neighborhood"]
    family_shards = [
        item
        for item in all_graph
        if item["producer"].get("kind") not in {"codeql_database", "producer_neighborhood"}
    ]
    assert len(family_shards) == 28 and len(cards) == 4 and len(prod_shards) == 4

    alt_shards = [
        item for item in document["indexes"]
        if item["name"] == "analysis" and item["shard_id"] == "alternate-cpg"
    ]
    assert len(alt_shards) == 1

    present = {(item["name"], item["shard_id"], item["sha256"]) for item in document["indexes"]}
    assert {(item["name"], item["shard_id"], item["sha256"]) for item in staged.upstream_shards} <= present

    shards = ShardSet(staged.run_root, family_shards)
    for scope_id, reason in (
        (FAILED, "database creation failed"),
        (GO, "no hash-pinned CodeQL graph export pack"),
    ):
        members = [item for item in family_shards if item["producer"]["scope_id"] == scope_id]
        assert list(shards.entities(members)) == [] and list(shards.relations(members)) == []
        cov_rows = shards.coverage(members)
        assert {r["status"] for r in cov_rows} == {"unavailable"}
        assert all(reason in r["gap"] for r in cov_rows)

    same_as = [
        rel
        for rel in shards.relations(family_shards, kinds=("SAME_AS",))
        if rel["source_id"] == staged.ids["step:0"]
    ]
    assert len(same_as) == 1 and same_as[0]["shard_id"] == f"graph-{SYNTHETIC}-dataflow_path"

    core = RetrievalCore(staged.runs, staged.run_id)
    syn_shards = ShardSet(
        staged.run_root, [item for item in family_shards if item["producer"]["scope_id"] == SYNTHETIC]
    )
    symbols = {row["name"]: row["identity"] for row in syn_shards.entities(syn_shards.shards, kinds=("symbol",))}
    assert core.query_code_graph(mode="callers", subject=symbols["copy_unchecked"])["results"]
    assert core.query_code_graph(mode="callees", subject=symbols["main"])["results"]
    sinks = core.query_code_graph(mode="sinks", subject=symbols["copy_unchecked"])["results"]
    sink = next(row for row in sinks if row["location"]["start_line"] == 45)
    assert core.query_code_graph(mode="paths", subject=sink["identity"])["results"]
    assert core.query_code_graph(mode="guards", subject=sink["identity"])["results"]
    assert core.query_code_graph(mode="sarif_path", subject=staged.ids["obs:bridged"])["results"]
    assert {row["payload"]["scope_id"] for row in core.list_codeql_databases()["results"]} == {
        SYNTHETIC,
        NATIVE,
        FAILED,
        GO,
    }

    full_shards = ShardSet(staged.run_root, document["indexes"])
    lang_rows = {row["language"]: row["lanes"]["code_graph"] for row in matrix.language_matrix(full_shards, {})}
    assert lang_rows["c/c++"]["state"] == "partial" and lang_rows["go"]["state"] == "unavailable"
    bu_rows = {row["build_unit_id"]: row["lanes"]["code_graph"] for row in matrix.build_unit_matrix(full_shards)}
    # No accepted secondary index holds a file of the native scope, so none of its calls was checked.
    assert bu_rows["build-unit-native"]["state"] == "partial"
    native_gaps = [gap for gap in outputs["crosscheck.scopes"]["gaps"] if gap.startswith(f"{NATIVE}: no_")]
    assert [gap.split(": ")[1] for gap in native_gaps] == ["no_secondary_index", "no_tree_sitter_index"]
    calls = shards.coverage([item for item in family_shards if item["shard_id"] == f"graph-{NATIVE}-call_site"])
    assert all(gap.partition(": ")[2] in calls[0]["gap"] for gap in native_gaps)

    steps = {jid: tuple(staged.config.job(jid).steps) for jid in (JOB_ID, "job_codeql_analysis")}
    handoffs = {
        JOB_ID: accepted_handoff(staged.run_root, JOB_ID),
        "job_codeql_analysis": accepted_handoff(staged.run_root, "job_codeql_analysis"),
    }
    inventory = build_inventory(
        InventoryInputs(
            run_root=staged.run_root,
            run_id=staged.run_id,
            target_snapshot=SNAPSHOT,
            job_steps=steps,
            artifacts={JOB_ID: PRODUCES, "job_codeql_analysis": ARTIFACTS_BY_JOB["job_codeql_analysis"]},
            consumes={JOB_ID: CONSUMES},
            handoffs=handoffs,
            unit_statuses={},
            shards=[*family_shards, *prod_shards],
        )
    )
    violations = [
        v for v in inventory["audit"]["violations"] if v["job_id"] == JOB_ID or JOB_ID in v["subject"]
    ]
    assert violations == []
    kinds = {
        row["output_kind"]: row["disposition"]
        for row in inventory["rows"]
        if row["job_id"] == JOB_ID
        and row["output_kind"].startswith("code_graph_")
        and row["output_kind"] != "code_graph_facts"
    }
    assert kinds == {
        "code_graph_stages": "artifact_only",
        "code_graph_checkpoints": "artifact_only",
        "code_graph_summary": "artifact_only",
        "code_graph_scorecard": "artifact_only",
    }

    changed_cat = tmp_path / "changed_catalog.json"
    cat_doc = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    cat_doc["revision"] = int(cat_doc["revision"]) + 1
    changed_cat.write_text(json.dumps(cat_doc), encoding="utf-8")

    second = _execute_units(staged, job=build_job(catalog_path=changed_cat), attempt_id="attempt_0002")
    assert second["outputs"]["load.accepted_inputs"]["reused_count"] == 4
    assert second["outputs"]["normalize.scopes"]["scopes"] == []
    assert second["outputs"]["crosscheck.scopes"]["scopes"] == []
    assert second["outputs"]["correlate.scopes"]["reused_count"] == 4

    third = _execute_units(staged, attempt_id="attempt_0003", with_releases=False)
    assert third["outputs"]["load.accepted_inputs"]["reused_count"] == 0


def test_two_databases_of_one_source_tree_are_both_checked_against_its_syntax(tmp_path, monkeypatch) -> None:
    staged = stage_run(tmp_path, twin=True)
    copied: list[str] = []
    monkeypatch.setattr(SharedSyntaxCalls, "_write", lambda self, copy, rows, _write=SharedSyntaxCalls._write: (
        copied.append(str(rows.shard["shard_id"])), _write(self, copy, rows))[1])
    result = _execute_units(staged)
    outputs = result["outputs"]
    assert copied == ["component-synthetic"]

    scopes = {item["scope_id"]: item for item in outputs["crosscheck.scopes"]["scopes"]}
    for scope_id in (SYNTHETIC, TWIN):
        assert [item["shard_id"] for item in scopes[scope_id]["producers"]["tree-sitter"]] == ["component-synthetic"]
        assert not [gap for gap in scopes[scope_id]["gaps"] if "no_tree_sitter_index" in gap]
    # clangd indexed one build: only the first database of the two has it.
    assert "clangd" in scopes[SYNTHETIC]["producers"] and "clangd" not in scopes[TWIN]["producers"]

    document = _publish_unit_handoff(staged, result)
    calls = {scope_id: [item for item in document["indexes"] if item["shard_id"] == f"graph-{scope_id}-call_site"]
             for scope_id in (SYNTHETIC, TWIN)}
    shards = ShardSet(staged.run_root, [item for items in calls.values() for item in items])
    checked = {}
    for scope_id, items in calls.items():
        rows = {row["identity"]: row["payload"] for row in shards.entities(items) if "cross_check" in row["payload"]}
        agreed = {identity: payload["producer"]["name"] for identity, payload in rows.items() if any(
            item["name"] == "tree-sitter" and item["state"] == "agree"
            for item in payload["cross_check"]["producers"])}
        assert Counter(agreed.values()) == {"codeql-export": 5, "tree-sitter": 1}
        checked[scope_id] = set(agreed)
    assert not checked[SYNTHETIC] & checked[TWIN]
    upstream = [item for item in document["indexes"] if item["shard_id"] == "component-synthetic"]
    assert len(upstream) == 1


def test_empty_scopes_analyzer_and_svf_crosscheck_catalog_drift_and_missing_shard_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from appsec_review.retrieval import write_manifest
    from tests.handoff_fixture import write_fixture_handoff

    staged = stage_run(tmp_path)

    monkeypatch.setattr(
        "appsec_review.jobs.job_code_graph_index.job.s.load_codeql_inputs",
        lambda _root, _snap: {"handoff": {"path": "h", "sha256": "0" * 64}, "scopes": []},
    )
    empty_res = _execute_units(staged, attempt_id="attempt_0010")
    assert empty_res["outputs"]["load.accepted_inputs"]["terminal_status"] == "NOT_APPLICABLE"
    assert empty_res["outputs"]["acceptance.publish_handoff"]["counts"]["databases"] == 0
    monkeypatch.undo()

    shutil.rmtree(staged.run_root / "jobs" / "job_clang_static_analysis", ignore_errors=True)
    cs_path = (
        staged.run_root
        / "jobs/job_clang_static_analysis/default/attempt_0001/out/clang_static_observations/cs-syn.sqlite"
    )
    cs_fp = "d" * 64
    builder = IndexBuilder(
        cs_path, name="observations", fingerprint=cs_fp, target_snapshot=SNAPSHOT, shard_id="cs-syn"
    )
    builder.add_entity(
        EntityRecord(
            LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"cs": "1"}),
            "cs1",
            "core.NullDereference",
            "null deref",
            {"scanner": "clang-static-analyzer", "native_rule_id": "core.NullDereference"},
            None,
        )
    )
    builder.add_coverage("observations:cs-syn", "complete", None)
    cs_sha = builder.build()
    cs_ident = IndexIdentity(
        "observations",
        INDEX_SCHEMA,
        cs_sha,
        cs_fp,
        cs_path.relative_to(staged.run_root).as_posix(),
        {"job": "job_clang_static_analysis", "project_root": "."},
        (),
        "cs-syn",
    )
    cs_man_path = (
        staged.run_root / "jobs/job_clang_static_analysis/default/attempt_0001/out/clang_static_summary/cs-man.json"
    )
    write_manifest(
        cs_man_path,
        run_id=staged.run_id,
        target_snapshot=SNAPSHOT,
        target_root=staged.target,
        indexes=[cs_ident],
    )
    cs_man_rel = cs_man_path.relative_to(staged.run_root).as_posix()
    cs_man_sha = file_sha256(cs_man_path)
    cs_attempt = staged.run_root / "data" / "jobs" / "job_clang_static_analysis" / "attempts" / "attempt_01"
    cs_res = {
        "schema": "appsec-review/unit-execution/2",
        "status": "SUCCEEDED",
        "outputs": {"pub.out": {"index_manifest": {"path": cs_man_rel, "sha256": cs_man_sha}}},
    }
    atomic_json(cs_attempt / "result.json", cs_res)
    cs_res_rel = (cs_attempt / "result.json").relative_to(staged.run_root).as_posix()
    write_fixture_handoff(
        staged.run_root,
        cs_attempt / "handoff.json",
        {
            "job_id": "job_clang_static_analysis",
            "attempt_id": "attempt_0001",
            "status": "ACCEPTED",
            "completion_status": "SUCCEEDED",
            "source_fingerprint": SNAPSHOT,
            "outputs": cs_res["outputs"],
            "artifacts": [
                {"path": cs_man_rel, "sha256": cs_man_sha, "size_bytes": cs_man_path.stat().st_size},
                {"path": cs_ident.relative_path, "sha256": cs_sha, "size_bytes": cs_path.stat().st_size},
                {
                    "path": cs_res_rel,
                    "sha256": file_sha256(cs_attempt / "result.json"),
                    "size_bytes": (cs_attempt / "result.json").stat().st_size,
                },
            ],
            "resolving_paths": {
                "attempt": cs_attempt.relative_to(staged.run_root).as_posix(),
                "result": cs_res_rel,
            },
        },
    )

    monkeypatch.setattr("appsec_review.jobs.job_code_graph_index.job.s.MAX_BROKEN_GAPS", 0)
    monkeypatch.setattr(
        "appsec_review.jobs.job_code_graph_index.job.apply_analyzer_sinks",
        lambda facts, *_a, **_kw: SimpleNamespace(
            facts=list(facts),
            summary={"corroborated": 1, "analyzer_only": 1, "gaps": ["analyzer_sink_gap"]},
        ),
    )
    monkeypatch.setattr(
        "appsec_review.jobs.job_code_graph_index.job.svf_cross_check",
        lambda facts, *_a, **_kw: SimpleNamespace(
            facts=list(facts),
            relations=[],
            summary={"states": {"disagree": 1}, "secondary_only": 1},
        ),
    )
    enriched = _execute_units(staged, attempt_id="attempt_0011")
    assert enriched["status"] == "COMPLETED_WITH_GAPS"
    assert any("svf_cross_check_disagreements" in g for g in enriched["outputs"]["crosscheck.scopes"]["gaps"])
    assert any("further broken code flows" in g for g in enriched["outputs"]["correlate.scopes"]["gaps"])
    monkeypatch.undo()

    job = build_job()
    norm_unit = next(u for u in job.units if u.unit_id == "normalize.scopes")
    ctx = _make_job_context(staged, attempt_id="attempt_0012")
    drift_outputs = {
        "load.accepted_inputs": {
            **enriched["outputs"]["load.accepted_inputs"],
            "catalog": {"release_id": "different-mid-attempt-release"},
        }
    }
    norm_ctx = UnitContext(
        job=ctx,
        unit_id="normalize.scopes",
        step_id="normalize",
        task_id="scopes",
        unit_root=ctx.step_dir("normalize", "scopes"),
        outputs=drift_outputs,
    )
    with pytest.raises(IntegrityError, match="catalog declaration changed during this attempt"):
        norm_unit.handler(norm_ctx)

    pub_unit = next(u for u in job.units if u.unit_id == "acceptance.publish_handoff")
    bad_load = json.loads(json.dumps(enriched["outputs"]["load.accepted_inputs"]))
    bad_load["scopes"][0]["inputs"]["observations"].append(
        {"name": "observations", "shard_id": "vanished-shard", "sha256": "f" * 64}
    )
    pub_ctx = UnitContext(
        job=ctx,
        unit_id="acceptance.publish_handoff",
        step_id="acceptance",
        task_id="publish_handoff",
        unit_root=ctx.step_dir("acceptance", "publish_handoff"),
        outputs={
            "load.accepted_inputs": bad_load,
            "correlate.scopes": enriched["outputs"]["correlate.scopes"],
        },
    )
    with pytest.raises(IntegrityError, match="no longer holds the shards"):
        pub_unit.handler(pub_ctx)
    assert asdict(cs_ident)["shard_id"] == "cs-syn" and SimpleNamespace(ok=True).ok


def test_publish_reads_again_only_the_index_files_that_changed_since_load(tmp_path: Path, monkeypatch) -> None:
    from appsec_review.storage import validation

    staged = _stage_single_scope_for_runner(tmp_path)
    outputs: dict[str, Any] = {}
    read: list[str] = []
    digest = validation.file_sha256

    def counted(path: Path) -> str:
        read.append(Path(path).relative_to(staged.run_root.resolve()).as_posix())
        return digest(path)

    monkeypatch.setattr(validation, "file_sha256", counted)
    ctx = _make_job_context(staged)

    def run(unit: Any, unit_outputs: Mapping[str, Any]) -> dict[str, Any]:
        task_id, step_id = split_unit_task_step(unit.unit_id)
        root = ctx.step_dir(step_id, task_id)
        root.mkdir(parents=True, exist_ok=True)
        read.clear()
        # The runner hands results from one step process to the next as JSON.
        return json.loads(json.dumps(unit.handler(UnitContext(
            job=ctx, unit_id=unit.unit_id, step_id=step_id, task_id=task_id, unit_root=root,
            outputs=unit_outputs))))

    *steps, publish = build_job().units
    for unit in steps:
        outputs[unit.unit_id] = run(unit, outputs)
    record = outputs["load.accepted_inputs"]["verified_files"]
    upstream = set(record["files"])
    assert upstream

    first = run(publish, outputs)
    assert not upstream & set(read)
    without = {**outputs, "load.accepted_inputs": {
        key: value for key, value in outputs["load.accepted_inputs"].items() if key != "verified_files"}}
    assert run(publish, without) == first
    assert upstream <= set(read)
    earlier = {**outputs, "load.accepted_inputs": {
        **outputs["load.accepted_inputs"], "verified_files": {**record, "attempt_id": "attempt_0000"}}}
    run(publish, earlier)
    assert upstream <= set(read)

    changed = staged.run_root / sorted(upstream)[0]
    before = changed.stat()
    body = bytearray(changed.read_bytes())
    body[-1] ^= 1
    changed.chmod(0o644)
    changed.write_bytes(body)
    os.utime(changed, ns=(before.st_atime_ns, before.st_mtime_ns))
    with pytest.raises(ValueError, match="integrity mismatch"):
        run(publish, outputs)


def _stage_single_scope_for_runner(tmp_path: Path) -> Staged:
    """Stage a single C++ scope with shard-bound CodeQL instance so JobRunner executes in <5s."""
    staged = stage_run(tmp_path, with_priority=False)
    run_root = staged.run_root
    cql_attempt = run_root / "jobs" / "job_codeql_analysis" / "default" / "attempt_0001"
    summary_dir = cql_attempt / "out" / "codeql_plan_and_summary"
    plan_path = summary_dir / "plan.json"
    exports_path = summary_dir / "graph-exports.json"
    alt_exports_path = cql_attempt / "out" / "codeql_graph_export" / "graph-exports.json"
    result_path = cql_attempt / "result.json"
    manifest_path = summary_dir / "codeql-attempt_0001.json"

    plan_doc = json.loads(plan_path.read_text(encoding="utf-8"))
    plan_doc["scopes"] = [sc for sc in plan_doc["scopes"] if sc["scope_id"] == SYNTHETIC]
    atomic_json(plan_path, plan_doc)

    exports_doc = json.loads(exports_path.read_text(encoding="utf-8"))
    exports_doc["exports"] = [ex for ex in exports_doc["exports"] if ex["scope_id"] == SYNTHETIC]
    atomic_json(exports_path, exports_doc)
    atomic_json(alt_exports_path, exports_doc)

    def _ref(path: Path) -> dict[str, Any]:
        return {
            "path": path.relative_to(run_root).as_posix(),
            "sha256": file_sha256(path),
            "size_bytes": path.stat().st_size,
        }

    plan_ref = _ref(plan_path)
    exports_ref = _ref(exports_path)
    manifest_ref = _ref(manifest_path)
    outputs = {
        "plan.inventory": {"plan": plan_ref},
        "execution.scopes": {
            "schema": exports_doc["schema"],
            "graph_export_artifact": exports_ref,
            "exports": exports_doc["exports"],
            "gaps": [],
        },
        "acceptance.publish_handoff": {"index_manifest": manifest_ref, "gaps": []},
    }
    atomic_json(result_path, {"schema": "appsec-review/unit-execution/2", "status": "SUCCEEDED", "outputs": outputs})

    accepted = accepted_handoff(run_root, "job_codeql_analysis")
    assert accepted is not None
    atomic_json(
        run_root / "data" / "indices" / "accepted.json",
        {
            "schema": "appsec-review/accepted-index-set/1",
            "run_id": staged.run_id,
            "target_snapshot": SNAPSHOT,
            "handoff_path": accepted.path,
            "handoff_sha256": accepted.sha256,
            "manifest_path": manifest_ref["path"],
            "manifest_sha256": manifest_ref["sha256"],
        },
    )
    return staged


def _assert_security_tagging_observes_all_code_graph_shards(
    staged: Staged, handoff: Mapping[str, Any]
) -> None:
    """Exercise AcceptedIndexes._open over every published code-graph shard."""
    from appsec_review.jobs.job_security_tagging.producers import AcceptedIndexes

    pub_manifest = (
        json.loads((staged.run_root / handoff["resolving_paths"]["result"]).read_text(encoding="utf-8"))
        ["outputs"]["acceptance.publish_handoff"]["index_manifest"]
    )
    accepted_indexes = AcceptedIndexes(
        staged.run_root,
        manifest_path=staged.run_root / pub_manifest["path"],
        manifest_sha256=pub_manifest["sha256"],
    )
    own_shards = [
        shard for shard in accepted_indexes.identities if (shard.get("producer") or {}).get("job") == JOB_ID
    ]
    assert len(own_shards) == 10
    assert {shard["name"] for shard in own_shards} == {"graph", "analysis"}
    for shard in own_shards:
        with accepted_indexes._open(shard) as db:
            db.execute("SELECT COUNT(*) FROM entities").fetchone()


def test_job_runner_binds_code_graph_shards_and_alternate_cpg_across_fresh_and_reused_attempts(
    tmp_path: Path,
) -> None:
    from appsec_review.runtime.runner import JobRunner

    staged = _stage_single_scope_for_runner(tmp_path)
    runner = JobRunner(staged.config)

    first = runner.run(
        build_job(), run_id=staged.run_id, target_root=staged.target, source_fingerprint=SNAPSHOT
    )
    assert first["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    first_ho = accepted_handoff(staged.run_root, JOB_ID).handoff
    first_result = json.loads((Path(first["attempt_root"]) / "result.json").read_text(encoding="utf-8"))
    pub_out = first_result["outputs"]["acceptance.publish_handoff"]
    manifest_doc, _ = load_verified_manifest(
        staged.run_root,
        staged.run_root / pub_out["index_manifest"]["path"],
        pub_out["index_manifest"]["sha256"],
    )
    own_shards = [item for item in manifest_doc["indexes"] if (item.get("producer") or {}).get("job") == JOB_ID]
    assert len(own_shards) == 10
    assert sum(1 for item in own_shards if item["name"] == "graph") == 9
    assert sum(1 for item in own_shards if item["name"] == "analysis" and item["shard_id"] == "alternate-cpg") == 1
    assert all(
        item["relative_path"].startswith(f"jobs/{JOB_ID}/default/attempt_0001/out/")
        for item in own_shards
    )

    bound = {(ref["path"], ref["sha256"]) for ref in first_ho["artifacts"]}
    for item in own_shards:
        assert (item["relative_path"], item["sha256"]) in bound

    alt_summary = json.loads((staged.run_root / pub_out["alternate_cpg"]["summary"]["path"]).read_text(encoding="utf-8"))
    for key in ("nodes", "edges", "paths"):
        jsonl_rel = alt_summary["artifacts"][key]
        assert jsonl_rel.endswith(f"cpg-{key}.jsonl")
        assert (jsonl_rel, file_sha256(staged.run_root / jsonl_rel)) in bound

    _assert_security_tagging_observes_all_code_graph_shards(staged, first_ho)

    from appsec_review.runtime.artifacts import seal_tree, unseal_tree
    first_attempt_dir = Path(first["attempt_root"])
    unseal_tree(first_attempt_dir)
    first_st = json.loads((first_attempt_dir / "status.json").read_text(encoding="utf-8"))
    atomic_json(first_attempt_dir / "status.json", {**first_st, "state": "completed"})
    seal_tree(first_attempt_dir)

    second = runner.run(
        build_job(), run_id=staged.run_id, target_root=staged.target, source_fingerprint=SNAPSHOT
    )
    assert second["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    second_ho = accepted_handoff(staged.run_root, JOB_ID).handoff
    second_result = json.loads((Path(second["attempt_root"]) / "result.json").read_text(encoding="utf-8"))
    assert second_result["outputs"]["correlate.scopes"]["reused_count"] == 1

    second_pub = second_result["outputs"]["acceptance.publish_handoff"]
    second_manifest, _ = load_verified_manifest(
        staged.run_root,
        staged.run_root / second_pub["index_manifest"]["path"],
        second_pub["index_manifest"]["sha256"],
    )
    second_own = [item for item in second_manifest["indexes"] if (item.get("producer") or {}).get("job") == JOB_ID]
    assert len(second_own) == 10
    second_bound = bound | {(ref["path"], ref["sha256"]) for ref in second_ho["artifacts"]}
    for item in second_own:
        assert (item["relative_path"], item["sha256"]) in second_bound

    _assert_security_tagging_observes_all_code_graph_shards(staged, second_ho)


def test_out_of_custody_checkpoint_not_reused_and_unbound_shard_handoff_rejected(tmp_path: Path) -> None:
    from appsec_review.jobs.job_code_graph_index.scopes import (
        CHECKPOINT_SCHEMA,
        reuse_checkpoint,
        scope_root,
    )
    from appsec_review.runtime.runner import JobRunner

    legacy_shard = (
        scope_root(tmp_path, "cpp-s1", "attempt_0001") / "indices" / "graph-cpp-s1-sink_site" / ("a" * 64 + ".sqlite")
    )
    legacy_shard.parent.mkdir(parents=True, exist_ok=True)
    legacy_shard.write_bytes(b"sqlite-placeholder")
    legacy_cp = scope_root(tmp_path, "cpp-s1", "attempt_0001") / "checkpoint.json"
    atomic_json(
        legacy_cp,
        {
            "schema": CHECKPOINT_SCHEMA,
            "identity": "ident-epoch1",
            "result": {
                "scope_id": "cpp-s1",
                "shards": [
                    {
                        "name": "graph",
                        "shard_id": "graph-cpp-s1-sink_site",
                        "relative_path": legacy_shard.relative_to(tmp_path).as_posix(),
                        "sha256": file_sha256(legacy_shard),
                    }
                ],
            },
        },
    )
    assert reuse_checkpoint(tmp_path, "cpp-s1", "ident-epoch1", attempt_id="attempt_0001") is None
    assert reuse_checkpoint(tmp_path, "cpp-s1", "ident-epoch1", attempt_id="attempt_0002") is None
    assert legacy_shard.is_file()

    run_dir = tmp_path / "runner"
    run_dir.mkdir()
    staged = _stage_single_scope_for_runner(run_dir)
    outcome = JobRunner(staged.config).run(
        build_job(), run_id=staged.run_id, target_root=staged.target, source_fingerprint=SNAPSHOT
    )
    assert (outcome["status"]["terminal_status"] if isinstance(outcome["status"], Mapping) else outcome["status"]) in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}
    res_doc = outcome["result"]
    pub_manifest = res_doc["outputs"]["acceptance.publish_handoff"]["index_manifest"]
    manifest_doc = json.loads((staged.run_root / pub_manifest["path"]).read_text(encoding="utf-8"))
    alt_shard = next(
        s for s in manifest_doc["indexes"] if s["name"] == "analysis" and s["shard_id"] == "alternate-cpg"
    )
    alt_file = staged.run_root / alt_shard["relative_path"]
    alt_file.chmod(0o644)
    alt_file.write_bytes(b"tampered-alternate-cpg-shard")
    with pytest.raises((IntegrityError, ValueError)):
        load_verified_manifest(
            staged.run_root,
            staged.run_root / pub_manifest["path"],
            pub_manifest["sha256"],
        )


def test_pipeline_skips_unrelated_shard_validation_rehashes_once_and_rejects_consumed_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import appsec_review.storage.validation as validation_mod
    from appsec_review.retrieval import write_manifest
    from tests.handoff_fixture import write_fixture_handoff

    staged = _stage_single_scope_for_runner(tmp_path)
    run_root = staged.run_root

    unrelated_path = run_root / "data" / "indices" / "binary" / "unrelated-bin.sqlite"
    unrelated_path.parent.mkdir(parents=True, exist_ok=True)
    unrelated_path.write_bytes(b"not-a-valid-sqlite-database-at-all")
    unrelated_ident = IndexIdentity(
        "binary",
        INDEX_SCHEMA,
        "b" * 64,
        "c" * 64,
        unrelated_path.relative_to(run_root).as_posix(),
        {"job": "job_binary_analysis"},
        (),
        "binary-unrelated",
    )

    shutil.rmtree(run_root / "jobs" / "job_tree_sitter_ast", ignore_errors=True)
    ts_path = (
        run_root / "jobs/job_tree_sitter_ast/default/attempt_0001/out/tree_sitter_ast/ts-py-01.sqlite"
    )
    ts_fp = "e" * 64
    ts_builder = IndexBuilder(
        ts_path, name="analysis", fingerprint=ts_fp, target_snapshot=SNAPSHOT, shard_id="tree-sitter-py-01"
    )
    ts_builder.add_coverage("tree_sitter:py", "complete", None)
    ts_sha = ts_builder.build()
    ts_ident = IndexIdentity(
        "analysis",
        INDEX_SCHEMA,
        ts_sha,
        ts_fp,
        ts_path.relative_to(run_root).as_posix(),
        {"job": "job_tree_sitter_ast", "language": "python", "scope_id": "py-01"},
        (),
        "tree-sitter-py-01",
    )

    cfg_dir = run_root / "jobs/job_tree_sitter_ast/default/attempt_0001/out/tree_sitter_cfg/py-01"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    nodes_file = cfg_dir / "nodes.jsonl"
    edges_file = cfg_dir / "edges.jsonl"
    nodes_file.write_text("", encoding="utf-8")
    edges_file.write_text("", encoding="utf-8")

    def _ref(path: Path) -> dict[str, Any]:
        return {
            "path": path.relative_to(run_root).as_posix(),
            "sha256": file_sha256(path),
            "size_bytes": path.stat().st_size,
        }

    nodes_ref = _ref(nodes_file)
    edges_ref = _ref(edges_file)
    cfg_man_file = cfg_dir / "manifest.json"
    atomic_json(
        cfg_man_file,
        {
            "schema": "appsec-review/tree-sitter-cfg/1",
            "scope_id": "py-01",
            "target_snapshot": SNAPSHOT,
            "nodes_artifact": nodes_ref,
            "edges_artifact": edges_ref,
        },
    )
    cfg_man_ref = _ref(cfg_man_file)
    ts_man_path = (
        run_root / "jobs/job_tree_sitter_ast/default/attempt_0001/out/tree_sitter_acceptance/ts-py-01.json"
    )
    write_manifest(
        ts_man_path, run_id=staged.run_id, target_snapshot=SNAPSHOT, target_root=staged.target, indexes=[ts_ident]
    )
    ts_man_ref = _ref(ts_man_path)
    ts_summary_file = (
        run_root
        / "jobs/job_tree_sitter_ast/default/attempt_0001/out/tree_sitter_acceptance/accepted-tree-sitter-ast.json"
    )
    atomic_json(
        ts_summary_file,
        {
            "schema": "appsec-review/tree-sitter-ast/1",
            "target_snapshot": SNAPSHOT,
            "dispositions": [
                {
                    "scope_id": "py-01",
                    "index_identity": asdict(ts_ident),
                    "cfg_artifacts": {"manifest": cfg_man_ref, "nodes": nodes_ref, "edges": edges_ref},
                }
            ],
        },
    )
    ts_sum_ref = _ref(ts_summary_file)
    ts_attempt = run_root / "data" / "jobs" / "job_tree_sitter_ast" / "attempts" / "attempt_0001"
    ts_res_file = ts_attempt / "result.json"
    ts_outputs = {
        "acceptance.publish_handoff": {
            "artifact": ts_sum_ref,
            "index_manifest": ts_man_ref,
        }
    }
    atomic_json(ts_res_file, {"schema": "appsec-review/unit-execution/2", "status": "SUCCEEDED", "outputs": ts_outputs})
    ts_res_ref = _ref(ts_res_file)
    write_fixture_handoff(
        run_root,
        ts_attempt / "handoff.json",
        {
            "job_id": "job_tree_sitter_ast",
            "attempt_id": "attempt_0001",
            "status": "ACCEPTED",
            "completion_status": "SUCCEEDED",
            "source_fingerprint": SNAPSHOT,
            "outputs": ts_outputs,
            "artifacts": [
                ts_res_ref,
                ts_sum_ref,
                ts_man_ref,
                cfg_man_ref,
                nodes_ref,
                edges_ref,
                _ref(ts_path),
            ],
            "resolving_paths": {
                "attempt": ts_attempt.relative_to(run_root).as_posix(),
                "result": ts_res_ref["path"],
            },
        },
    )

    base_manifest_path = (
        run_root / "jobs/job_codeql_analysis/default/attempt_0001/out/codeql_plan_and_summary/codeql-attempt_0001.json"
    )
    manifest_doc = json.loads(base_manifest_path.read_text(encoding="utf-8"))
    existing_indexes = [
        IndexIdentity(**{**item, "gaps": tuple(item.get("gaps", ()))}) for item in manifest_doc["indexes"]
    ]
    claimed_manifest_path = run_root / "data" / "indices" / "manifests" / "claimed-attempt-input.json"
    write_manifest(
        claimed_manifest_path,
        run_id=staged.run_id,
        target_snapshot=SNAPSHOT,
        target_root=staged.target,
        indexes=[*existing_indexes, unrelated_ident, ts_ident],
    )
    claimed_sha = file_sha256(claimed_manifest_path)

    from appsec_review.retrieval import index as retrieval_index

    real_sha256 = validation_mod.file_sha256
    hash_counts: dict[str, int] = {}

    def _counting_sha256(path: Path) -> str:
        try:
            rel = Path(path).resolve().relative_to(run_root.resolve()).as_posix()
            hash_counts[rel] = hash_counts.get(rel, 0) + 1
        except ValueError:
            pass
        return real_sha256(path)

    validated_shards: list[tuple[str, str]] = []
    real_validate = retrieval_index._validate_payload_database

    def _spy_validate(r_root, database, identity, document, **kwargs):
        validated_shards.append((identity.producer.get("job", ""), identity.shard_id))
        return real_validate(r_root, database, identity, document, **kwargs)

    monkeypatch.setattr(validation_mod, "file_sha256", _counting_sha256)
    monkeypatch.setattr(retrieval_index, "_validate_payload_database", _spy_validate)

    outcome = _execute_units(
        staged,
        attempt_id="attempt_0020",
        input_manifest_path=claimed_manifest_path,
        input_manifest_sha256=claimed_sha,
    )
    assert (outcome["status"]["terminal_status"] if isinstance(outcome["status"], Mapping) else outcome["status"]) in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}
    assert hash_counts.get(unrelated_ident.relative_path, 0) == 0
    assert all(job_name != "job_binary_analysis" for job_name, _ in validated_shards)
    assert hash_counts.get(ts_ident.relative_path, 0) == 1
    from collections import Counter

    shard_validations = Counter(validated_shards)
    assert all(count == 1 for count in shard_validations.values()), shard_validations
    published_manifest = json.loads(
        (run_root / outcome["outputs"]["acceptance.publish_handoff"]["index_manifest"]["path"]).read_text(
            encoding="utf-8"
        )
    )
    own_shards = [
        item for item in published_manifest["indexes"] if (item.get("producer") or {}).get("job") == JOB_ID
    ]
    assert own_shards
    for item in own_shards:
        assert hash_counts.get(item["relative_path"], 0) <= 1
        if item["shard_id"] == "alternate-cpg":
            assert hash_counts.get(item["relative_path"], 0) == 0
    monkeypatch.undo()

    consumed_clangd = next(
        item
        for item in staged.upstream_shards
        if (item.get("producer") or {}).get("job") == "job_cpp_symbol_index"
    )
    clangd_file = run_root / consumed_clangd["relative_path"]
    clangd_file.chmod(0o644)
    clangd_file.write_bytes(b"corrupted-consumed-shard")
    bad_outcome = _execute_units(
        staged,
        attempt_id="attempt_0021",
        input_manifest_path=claimed_manifest_path,
        input_manifest_sha256=claimed_sha,
    )
    assert bad_outcome["status"] == "FAILED"
