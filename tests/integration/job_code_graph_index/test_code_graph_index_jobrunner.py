"""Pre-walk JobRunner and Dagster graph suite for job_code_graph_index relocated under T-113.

Code-level contract, producer-neighborhood, scope-custody/checkpoint/card, and unit-handler
replacements live under ``tests/unit/job_code_graph_index/``.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.graph.catalog import CATALOG_PATH
from appsec_review.graph.contract import GRAPH_INDEX, Family
from appsec_review.indexing import matrix
from appsec_review.indexing.inventory import InventoryInputs, build_inventory
from appsec_review.indexing.store import ShardSet, accepted_handoff
from appsec_review.jobs.job_code_graph_index import JOB_ID, build_job
from appsec_review.jobs.job_code_graph_index.job import CONSUMES, PRODUCES
from appsec_review.jobs.job_codeql_analysis.job import PRODUCES as CODEQL_PRODUCES
from appsec_review.retrieval import RetrievalCore
from appsec_review.retrieval.core import resolve_accepted_manifest
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.runtime import Job, Unit, UnitExecutor
from appsec_review.runtime.runner import JobRunner
from appsec_review.storage import file_sha256
from tests.fixtures.graph.job.builder import (
    FAILED, GO, NATIVE, ROOT, SNAPSHOT, SYNTHETIC, Staged, stage_run,
)

pytestmark = pytest.mark.integration

FAMILIES = [family.value for family in Family]
SUCCEEDED_SCOPES = (SYNTHETIC, NATIVE)
UNAVAILABLE_SCOPES = (FAILED, GO)


def _run(staged: Staged, job=None) -> dict[str, Any]:
    from appsec_review.storage import atomic_json
    outcome = JobRunner(staged.config).run(job or build_job(), run_id=staged.run_id, target_root=staged.target,
                                           source_fingerprint=SNAPSHOT)
    accepted = accepted_handoff(staged.run_root, JOB_ID)
    manifest_ref = _outputs(outcome)["acceptance.publish_handoff"]["index_manifest"]
    if accepted is not None:
        atomic_json(staged.run_root / "data" / "indices" / "accepted.json", {
            "schema": "appsec-review/accepted-index-set/1",
            "run_id": staged.run_id,
            "target_snapshot": SNAPSHOT,
            "handoff_path": accepted.path,
            "handoff_sha256": accepted.sha256,
            "manifest_path": manifest_ref["path"],
            "manifest_sha256": manifest_ref["sha256"],
        })
    return dict(outcome)


def _outputs(outcome: dict[str, Any]) -> dict[str, Any]:
    return json.loads((Path(outcome["attempt_root"]) / "result.json").read_text(encoding="utf-8"))["outputs"]


def _manifest(staged: Staged) -> dict[str, Any]:
    path, sha = resolve_accepted_manifest(staged.run_root)
    document, _ = load_verified_manifest(staged.run_root, path, sha)
    return document


def _all_graph(document: dict[str, Any]) -> list[dict[str, Any]]:
    return [item for item in document["indexes"] if item["name"] == GRAPH_INDEX]


def _cards(document: dict[str, Any]) -> list[dict[str, Any]]:
    return [item for item in _all_graph(document) if item["producer"].get("kind") == "codeql_database"]


def _producers(document: dict[str, Any]) -> list[dict[str, Any]]:
    return [item for item in _all_graph(document) if item["producer"].get("kind") == "producer_neighborhood"]


def _graph(document: dict[str, Any]) -> list[dict[str, Any]]:
    return [item for item in _all_graph(document)
            if item["producer"].get("kind") not in {"codeql_database", "producer_neighborhood"}]


@pytest.fixture()
def staged(tmp_path: Path) -> Staged:
    return stage_run(tmp_path)


@pytest.fixture()
def published(staged: Staged) -> tuple[Staged, dict[str, Any]]:
    outcome = _run(staged)
    assert outcome["status"]["status"] == "COMPLETED_WITH_GAPS"
    return staged, outcome


def test_graph_reads_export_reference_published_by_real_job_runner(staged):
    import shutil
    from appsec_review.jobs.job_code_graph_index.scopes import load_codeql_inputs

    prior_accepted = accepted_handoff(staged.run_root, "job_codeql_analysis")
    prior_attempt = staged.run_root / "jobs" / "job_codeql_analysis" / "default" / "attempt_0001"
    result = json.loads((staged.run_root / prior_accepted.handoff["resolving_paths"]["result"]).read_bytes())
    unit_items = list(result["outputs"].items())

    def _rewrite_refs(node, attempt_id: str):
        if isinstance(node, dict):
            updated = {k: _rewrite_refs(v, attempt_id) for k, v in node.items()}
            if "path" in updated and isinstance(updated["path"], str) and "attempt_0001/" in updated["path"]:
                rel = updated["path"].replace("attempt_0001/", f"{attempt_id}/")
                updated["path"] = rel
                candidate = staged.run_root / rel
                if candidate.is_file() and "sha256" in updated:
                    updated["sha256"] = file_sha256(candidate)
                    if "size_bytes" in updated:
                        updated["size_bytes"] = candidate.stat().st_size
            return updated
        if isinstance(node, list):
            return [_rewrite_refs(v, attempt_id) for v in node]
        return node

    def _make_handler(idx: int, raw_output: dict[str, Any]):
        def _handler(unit):
            attempt_id = unit.job.attempt_id
            if idx == 0:
                dst_out = unit.job.attempt_root / "out"
                if dst_out.exists():
                    shutil.rmtree(dst_out)
                shutil.copytree(prior_attempt / "out", dst_out)
                # Update JSON files inside out/ whose embedded paths reference attempt_0001
                for _ in range(2):
                    for json_file in sorted(dst_out.rglob("*.json")):
                        doc = json.loads(json_file.read_text(encoding="utf-8"))
                        rewritten = _rewrite_refs(doc, attempt_id)
                        if rewritten != doc:
                            json_file.write_text(json.dumps(rewritten, indent=2, sort_keys=True), encoding="utf-8")
            return _rewrite_refs(raw_output, attempt_id)
        return _handler

    units = tuple(Unit(unit_id, _make_handler(idx, output)) for idx, (unit_id, output) in enumerate(unit_items))
    job = Job("job_codeql_analysis", "codeql_analysis", UnitExecutor(units).execute,
              units=units, produces=CODEQL_PRODUCES)
    outcome = JobRunner(staged.config).run(
        job, run_id=staged.run_id, target_root=staged.target, source_fingerprint=SNAPSHOT)

    republished = accepted_handoff(staged.run_root, "job_codeql_analysis")
    assert republished is not None
    reference = outcome["result"]["outputs"]["execution.scopes"]["graph_export_artifact"]
    assert any(item["path"] == reference["path"] and item["sha256"] == reference["sha256"]
               for item in republished.handoff["artifacts"])
    inputs = load_codeql_inputs(staged.run_root, SNAPSHOT)
    assert {scope["scope_id"] for scope in inputs["scopes"]} == {SYNTHETIC, NATIVE, FAILED, GO}
    assert inputs["handoff"]["path"] == republished.path
    assert inputs["handoff"]["sha256"] == file_sha256(staged.run_root / republished.path)


def test_catalog_release_changes_graph_scope_identity_without_changing_database(published):
    from appsec_review.graph.contract import GraphSettings
    from appsec_review.jobs.job_code_graph_index.scopes import scope_identity
    _, outcome = published
    loaded = _outputs(outcome)["load.accepted_inputs"]
    scope = loaded["scopes"][0]
    arguments = dict(snapshot=SNAPSHOT, columns_release=loaded["columns_release"],
                     settings=GraphSettings(), tool_version=loaded["tool_version"],
                     implementation=loaded["implementation"])
    first = scope_identity(scope, catalog_release="fixture-1", **arguments)
    second = scope_identity(scope, catalog_release="fixture-2", **arguments)
    assert first != second
    assert scope["database_identity"]


def test_one_graph_shard_per_scope_and_family_with_producer_keys_and_coverage(published) -> None:
    staged, outcome = published
    document = _manifest(staged)
    graph = _graph(document)
    assert sorted((item["producer"]["scope_id"], item["producer"]["family"]) for item in graph) == sorted(
        (scope, family) for scope in (*SUCCEEDED_SCOPES, *UNAVAILABLE_SCOPES) for family in FAMILIES)
    for item in graph:
        producer = item["producer"]
        assert producer["job"] == JOB_ID and producer["language"] in {"cpp", "go"}
        assert producer["build_unit_id"].startswith("build-unit-")
        assert item["shard_id"] == f"graph-{producer['scope_id']}-{producer['family']}"
    shards = ShardSet(staged.run_root, graph)
    coverage = {(row["shard_id"], row["area"]): row["status"] for row in shards.coverage(shards.shards)}
    assert len(coverage) == len(graph)
    for (shard_id, area), _status in coverage.items():
        scope, family = shard_id.removeprefix("graph-").rsplit("-", 1)
        assert area == f"graph:{scope}:{family}"
    for item in graph:
        kinds = {row["kind"] for row in shards.entities([item])}
        family = item["producer"]["family"]
        assert kinds <= ({family, "symbol"} if family == "call_site" else {family})
    handoff = accepted_handoff(staged.run_root, JOB_ID)
    assert handoff is not None and handoff.handoff["outputs"]["acceptance.publish_handoff"]["index_manifest"][
        "path"] == resolve_accepted_manifest(staged.run_root)[0].relative_to(staged.run_root).as_posix()
    assert sorted(item["producer"]["scope_id"] for item in _cards(document)) == sorted(
        (*SUCCEEDED_SCOPES, *UNAVAILABLE_SCOPES))
    assert all(item["shard_id"] == f"graph-{item['producer']['scope_id']}-database"
               and "family" not in item["producer"] for item in _cards(document))
    counts = _outputs(outcome)["acceptance.publish_handoff"]["counts"]
    assert sorted(item["producer"]["scope_id"] for item in _producers(document)) == sorted(
        (*SUCCEEDED_SCOPES, *UNAVAILABLE_SCOPES))
    assert all(item["shard_id"] == f"graph-{item['producer']['scope_id']}-producers"
               and "family" not in item["producer"] for item in _producers(document))
    assert counts["shards"] == 36 and counts["databases"] == 4


def test_upstream_shards_are_composed_never_dropped(published) -> None:
    staged, _ = published
    document = _manifest(staged)
    present = {(item["name"], item["shard_id"], item["sha256"]) for item in document["indexes"]}
    assert {(item["name"], item["shard_id"], item["sha256"]) for item in staged.upstream_shards} <= present
    assert len(document["upstream_manifests"]) == 1


def test_failed_or_inapplicable_scope_publishes_unavailable_rows_for_all_families_and_no_entities(published) -> None:
    staged, _ = published
    graph = _graph(_manifest(staged))
    shards = ShardSet(staged.run_root, graph)
    for scope, reason in ((FAILED, "database creation failed"), (GO, "no hash-pinned CodeQL graph export pack")):
        members = [item for item in graph if item["producer"]["scope_id"] == scope]
        assert sorted(item["producer"]["family"] for item in members) == sorted(FAMILIES)
        assert list(shards.entities(members)) == [] and list(shards.relations(members)) == []
        rows = shards.coverage(members)
        assert {row["status"] for row in rows} == {"unavailable"} and len(rows) == 7
        assert all(reason in row["gap"] and row["gap"].startswith("export_unavailable") for row in rows)


def test_cross_check_disagreement_and_secondary_only_make_call_sites_partial_and_relations_resolve(published) -> None:
    staged, outcome = published
    graph = _graph(_manifest(staged))
    [call_shard] = [item for item in graph if item["producer"]["scope_id"] == SYNTHETIC
                    and item["producer"]["family"] == "call_site"]
    shards = ShardSet(staged.run_root, graph)
    [row] = shards.coverage([call_shard])
    assert row["status"] == "partial" and "cross_check_disagreements: 1" in row["gap"]
    states = _outputs(outcome)["crosscheck.scopes"]["scopes"][0]["states"]
    assert (states["agree"], states["disagree"]) == (1, 1)
    calls = list(shards.entities([call_shard], kinds=("call_site",)))
    secondary = [item for item in calls if item["payload"]["result"]["callee"]["dispatch"] == "secondary_only"]
    assert len(secondary) == 1 and secondary[0]["payload"]["admissibility"]["direct_eligible"] is False
    relations = list(shards.relations([call_shard]))
    contains = [item for item in relations if item["kind"] == "CONTAINS" and item["target_id"] == secondary[0]["identity"]]
    assert contains and contains[0]["source_id"] == staged.ids["clangd:main"]
    assert any(item["kind"] == "CONTRADICTS" and item["target_id"] == staged.ids["clangd:forward"]
               for item in relations)
    assert any(item["kind"] == "SAME_AS" and item["target_id"] == staged.ids["clangd:copy_checked"]
               for item in relations)
    native_calls = [item for item in graph if item["producer"]["scope_id"] == NATIVE
                    and item["producer"]["family"] == "call_site"]
    assert {entity["payload"]["cross_check"]["state"]
            for entity in shards.entities(native_calls, kinds=("call_site",))} == {"not_covered"}


def test_broken_sarif_flows_are_dataflow_path_coverage_gaps(published) -> None:
    staged, outcome = published
    graph = _graph(_manifest(staged))
    [path_shard] = [item for item in graph if item["producer"]["scope_id"] == SYNTHETIC
                    and item["producer"]["family"] == "dataflow_path"]
    [row] = ShardSet(staged.run_root, graph).coverage([path_shard])
    assert row["status"] == "partial"
    assert f"sarif_correlation_broken: observation {staged.ids['obs:broken']} code_flow 0.0: source_unmatched" \
        in row["gap"]
    states = _outputs(outcome)["correlate.scopes"]["scopes"][0]["counts"]["correlation_states"]
    assert states == {"bridged": 1, "partial": 0, "broken": 1}


def test_rerun_reuses_every_scope_checkpoint(published) -> None:
    staged, first = published
    before = {item["shard_id"]: item["sha256"] for item in _all_graph(_manifest(staged))}
    second = _run(staged)
    outputs = _outputs(second)
    assert outputs["load.accepted_inputs"]["reused_count"] == 4
    assert outputs["normalize.scopes"]["scopes"] == [] and outputs["crosscheck.scopes"]["scopes"] == []
    assert outputs["correlate.scopes"]["reused_count"] == 4
    assert all(item["checkpoint_reused"] for item in outputs["correlate.scopes"]["scopes"])
    assert {item["shard_id"]: item["sha256"] for item in _all_graph(_manifest(staged))} == before
    assert second["status"]["attempt_id"] != first["status"]["attempt_id"]


def _changed_catalog(tmp_path: Path) -> Path:
    catalog = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    catalog["revision"] = int(catalog["revision"]) + 1
    changed = tmp_path / "catalog.json"
    changed.write_text(json.dumps(catalog, indent=2), encoding="utf-8")
    return changed


def test_supplied_catalog_change_without_release_bump_does_not_fingerprint_or_invalidate(published, tmp_path: Path) -> None:
    staged, _ = published
    document = _manifest(staged)
    graph_before = {item["shard_id"]: item["sha256"] for item in _all_graph(document)}
    others_before = sorted((item["name"], item["shard_id"], item["sha256"]) for item in document["indexes"]
                           if item["name"] != GRAPH_INDEX)
    export_checkpoints = {scope: file_sha256(staged.export_dir(scope).parent / "export-checkpoint.json")
                          for scope in SUCCEEDED_SCOPES}
    export_files = {path: file_sha256(path) for scope in SUCCEEDED_SCOPES
                    for path in staged.export_dir(scope).iterdir()}
    changed = _changed_catalog(tmp_path)
    outputs = _outputs(_run(staged, build_job(catalog_path=changed)))
    assert outputs["load.accepted_inputs"]["reused_count"] == 4
    assert len(outputs["normalize.scopes"]["scopes"]) == 0
    after = _manifest(staged)
    graph_after = {item["shard_id"]: item["sha256"] for item in _all_graph(after)}
    assert graph_after.keys() == graph_before.keys()
    assert graph_after == graph_before
    assert {item["producer"]["catalog_release"] for item in _all_graph(after)} == {
        outputs["load.accepted_inputs"]["catalog"]["release_id"]}
    assert sorted((item["name"], item["shard_id"], item["sha256"]) for item in after["indexes"]
                  if item["name"] != GRAPH_INDEX) == others_before
    assert {scope: file_sha256(staged.export_dir(scope).parent / "export-checkpoint.json")
            for scope in SUCCEEDED_SCOPES} == export_checkpoints
    assert {path: file_sha256(path) for path in export_files} == export_files


def test_a_catalog_declaration_other_than_the_frozen_release_fails_the_load_unit(
        staged: Staged, tmp_path: Path, monkeypatch) -> None:
    from dataclasses import replace
    from appsec_review.graph.catalog import load_catalog
    changed = replace(load_catalog(), release_id="different-release")
    monkeypatch.setattr("appsec_review.jobs.job_code_graph_index.job.load_catalog",
                        lambda *args, **kwargs: changed)
    with pytest.raises(RuntimeError, match="partial failure") as exc_info:
        _run(staged, build_job(catalog_path=_changed_catalog(tmp_path)))
    assert type(exc_info.value.__cause__).__name__ == "IntegrityError"
    attempt = staged.run_root / "jobs" / JOB_ID / "default" / "attempt_0001"
    status = json.loads((attempt / "status.json").read_text(encoding="utf-8"))
    assert status["terminal_status"] == "FAILED"
    assert accepted_handoff(staged.run_root, JOB_ID) is None


@pytest.mark.parametrize("victim", ["call_sites.json", "export-manifest.json"])
def test_tampered_export_fails_the_load_unit_with_an_integrity_error(staged: Staged, victim: str) -> None:
    path = staged.export_dir(SYNTHETIC) / victim
    data = bytearray(path.read_bytes())
    data[data.index(b"1")] = ord("2")
    path.write_bytes(bytes(data))
    with pytest.raises((RuntimeError, ValueError), match="partial failure|integrity mismatch"):
        _run(staged)
    assert accepted_handoff(staged.run_root, JOB_ID) is None


def test_a_source_changed_after_acceptance_fails_the_load_unit(staged: Staged) -> None:
    (staged.target / "src" / "synthetic.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="partial failure"):
        _run(staged)


def test_query_code_graph_answers_every_mode_over_the_job_output(published) -> None:
    staged, _ = published
    core = RetrievalCore(staged.runs, staged.run_id)
    graph = _graph(_manifest(staged))
    shards = ShardSet(staged.run_root, [item for item in graph if item["producer"]["scope_id"] == SYNTHETIC])
    symbols = {row["name"]: row["identity"] for row in shards.entities(shards.shards, kinds=("symbol",))}

    callers = core.query_code_graph(mode="callers", subject=symbols["copy_unchecked"])
    direct = [row for row in callers["results"] if "closure_role" not in row]
    assert len(direct) == 2 and {row["kind"] for row in direct} == {"call_site"}
    callees = core.query_code_graph(mode="callees", subject=symbols["main"])
    assert {row["payload"]["result"]["callee"]["display"] for row in callees["results"]} >= {
        "copy_checked", "copy_unchecked", "dispatch", "forward"}

    sinks = core.query_code_graph(mode="sinks", subject=symbols["copy_unchecked"])
    assert sorted((row["location"]["start_line"], row["payload"]["result"]["sink_class"])
                  for row in sinks["results"]) == [(43, "memory_write"), (45, "memory_write")]
    sink = next(row for row in sinks["results"] if row["location"]["start_line"] == 45)
    paths = core.query_code_graph(mode="paths", subject=sink["identity"])
    assert [row["payload"]["result"]["hop_count"] for row in paths["results"]] == [4, 5]
    guards = core.query_code_graph(mode="guards", subject=sink["identity"])
    assert [row["payload"]["result"]["guard_state"] for row in guards["results"]] == ["non_dominating", "none"]

    bridged = core.query_code_graph(mode="sarif_path", subject=staged.ids["obs:bridged"])
    [row] = bridged["results"]
    assert row["kind"] == "dataflow_path" and row["payload"]["result"]["source"]["source_class"] == "environment"
    correlation = row["correlation"]
    assert (correlation["state"], correlation["code_flow"], correlation["thread_flow"], correlation["exact"]) == (
        "bridged", 0, 0, True)
    assert correlation["rule"] == "graph-sarif-correlation/1" and len(correlation["matched_steps"]) == 5
    assert core.find(identity=row["identity"], limit=1)["results"][0]["identity"] == row["identity"]
    broken = core.query_code_graph(mode="sarif_path", subject=staged.ids["obs:broken"])
    assert broken["results"] == []
    assert any("code_flow 0 is broken" in gap and "source_unmatched" in gap for gap in broken["coverage_gaps"])


def test_priority_flow_steps_are_linked_same_as_onto_the_correlated_path(published) -> None:
    staged, _ = published
    graph = _graph(_manifest(staged))
    shards = ShardSet(staged.run_root, graph)
    same_as = [item for item in shards.relations(graph, kinds=("SAME_AS",))
               if item["source_id"] == staged.ids["step:0"]]
    assert len(same_as) == 1 and same_as[0]["shard_id"] == f"graph-{SYNTHETIC}-dataflow_path"


def test_code_graph_matrix_lane_is_computed_from_the_job_output(published) -> None:
    staged, _ = published
    shards = ShardSet(staged.run_root, _manifest(staged)["indexes"])
    rows = {row["language"]: row["lanes"]["code_graph"] for row in matrix.language_matrix(shards, {})}
    assert rows["c/c++"]["state"] == "partial"
    assert set(rows["c/c++"]["families"].values()) == {"partial"}
    assert rows["go"]["state"] == "unavailable" and "every fact family unavailable" in rows["go"]["basis"]
    units = {row["build_unit_id"]: row["lanes"]["code_graph"] for row in matrix.build_unit_matrix(shards)}
    assert units["build-unit-native"]["state"] == "complete"
    assert units["build-unit-synthetic"]["state"] == "partial"
    assert units["build-unit-broken"]["state"] == "unavailable"


def test_dataset_declarations_pass_the_inventory_audit_including_unavailable_shards(published) -> None:
    staged, _ = published
    config = staged.config
    steps = {job_id: tuple(config.job(job_id).steps) for job_id in (JOB_ID, "job_codeql_analysis")}
    graph = [*_graph(_manifest(staged)), *_producers(_manifest(staged))]
    handoffs = {JOB_ID: accepted_handoff(staged.run_root, JOB_ID),
                "job_codeql_analysis": accepted_handoff(staged.run_root, "job_codeql_analysis")}
    inventory = build_inventory(InventoryInputs(
        run_root=staged.run_root, run_id=staged.run_id, target_snapshot=SNAPSHOT, job_steps=steps,
        artifacts={JOB_ID: PRODUCES, "job_codeql_analysis": CODEQL_PRODUCES},
        consumes={JOB_ID: tuple(sorted({art.job for art in CONSUMES}))},
        handoffs=handoffs, unit_statuses={}, shards=graph))
    violations = [item for item in inventory["audit"]["violations"]
                  if item["job_id"] == JOB_ID or "code-graph" in item["subject"] or JOB_ID in item["subject"]]
    assert violations == []
    rows = [row for row in inventory["rows"] if row["job_id"] == JOB_ID]
    facts = {row["scope"]: row["disposition"] for row in rows if row["output_kind"] == "index_graph"}
    assert len(facts) == 32
    assert {facts[f"graph-{scope}-{family}"] for scope in UNAVAILABLE_SCOPES for family in FAMILIES} == {"unavailable"}
    assert {facts[f"graph-{NATIVE}-{family}"] for family in FAMILIES} == {"indexed"}
    kinds = {row["output_kind"]: row["disposition"] for row in rows if row["output_kind"].startswith("code_graph_")}
    assert kinds == {"code_graph_facts": "artifact_only", "code_graph_stages": "artifact_only",
                     "code_graph_checkpoints": "artifact_only", "code_graph_summary": "artifact_only",
                     "code_graph_scorecard": "artifact_only"}


def test_dagster_ops_and_wave_dependencies_match_the_configured_topology() -> None:
    pytest.importorskip("dagster")
    from appsec_review.orchestration.dagster.adapter import build_definitions

    path = ROOT / "appsec-review.toml"
    graph = build_definitions(path).get_job_def("wave1_review").graph
    names = {node.name for node in graph.node_defs}
    config = load_config(path).job(JOB_ID)
    expected = {f"code_graph_index__{step}__{task}" for step in config.steps for task in config.step(step).tasks}
    assert expected | {"code_graph_index__begin", "code_graph_index__finalize"} <= names

    def upstream(node: str) -> set[str]:
        mapping = graph.dependency_structure.input_to_upstream_outputs_for_node(node)
        return {output.node_name for outputs in mapping.values() for output in outputs}

    def ancestors(node: str) -> set[str]:
        found, pending = set(), [node]
        while pending:
            for parent in upstream(pending.pop()) - found:
                found.add(parent)
                pending.append(parent)
        return found

    assert ancestors("code_graph_index__begin") >= {
        "codeql_analysis__finalize", "review_prioritization__finalize", "cpp_symbol_index__finalize",
        "cpp_compiled_analysis__finalize"}
    assert "code_graph_index__finalize" in upstream("security_tagging__begin")
    assert "code_graph_index__finalize" in ancestors("review_data_indexing__begin")
    assert upstream("code_graph_index__normalize__scopes") >= {"code_graph_index__load__accepted_inputs"}
    assert upstream("code_graph_index__acceptance__publish_handoff") >= {"code_graph_index__correlate__scopes"}


def test_published_cards_are_listed_by_the_retrieval_tool(published) -> None:
    staged, _ = published
    core = RetrievalCore(staged.runs, staged.run_id)
    cards = _cards(_manifest(staged))
    assert cards and all(card["producer"]["kind"] == "codeql_database" for card in cards)
    listed = core.list_codeql_databases()["results"]
    assert {row["payload"]["scope_id"] for row in listed} == {card["producer"]["scope_id"] for card in cards}
    assert all(row["kind"] == "codeql_database" and row["identity"].startswith("asr:codeql_database:")
               for row in listed)
