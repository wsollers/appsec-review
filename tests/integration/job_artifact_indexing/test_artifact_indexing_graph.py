"""Pre-walk graph suite of job_artifact_indexing, pending replacement (T-113).

Every case here publishes a synthetic language-build handoff with ``_seed`` and runs the job through
``GraphRunner`` or a ``JobRunner`` claim, so it belongs to the integration tier. At HEAD 05ac85ae the
GraphRunner cases fail at admission with ``required input unavailable: job_language_build/handoff``
and the explicit-claim cases with ``producer output contract mismatch:
job_language_build/topology_refinement_inputs`` (the synthetic handoff declares no language-build
datasets); ``test_iteration_terminal_receipts_cross_accepted_artifact_index`` additionally asserts
build-iteration dispositions that changed (``independent`` is now ``unsupported``). Stale fixtures,
not regressions of this job. The code-level claims (identities, fingerprints, receipt validation,
Node checks, relations, catalogs, shard reuse) now live in ``tests/unit/job_artifact_indexing/``.
``_seed``, ``_identity`` and ``_publish_changed_language_receipts`` are imported by other
integration files and by ``tests/test_operation_telemetry_gaps.py``.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import shutil
import sqlite3
from unittest.mock import Mock

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.jobs.job_artifact_indexing import (
    build_job,
    canonical_artifact_identity,
    load_accepted_artifact_index,
)
from appsec_review.jobs.job_artifact_indexing.job import _finish_shard
from appsec_review.retrieval import (
    INDEX_SCHEMA,
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RetrievalCore,
    index_fingerprint,
    write_manifest,
)
from appsec_review.runtime import GraphRunner
from appsec_review.runtime.runner import JobRunner
from appsec_review.storage import atomic_json, file_sha256


ROOT = Path(__file__).parents[3]
RUN_ID = "2026-10-08-0001"


def _identity(run_root: Path, path: Path) -> dict[str, object]:
    return {"path": path.relative_to(run_root).as_posix(), "sha256": file_sha256(path),
            "size_bytes": path.stat().st_size}


def _seed(tmp_path: Path, *, source_files: dict[str, str] | None = None,
          build_families: tuple[str, ...] = ("native", "dotnet", "wasm", "python"), publish: bool = True):
    config_path = tmp_path / "appsec-review.toml"
    config_text = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    if "[jobs.job_artifact_indexing]" not in config_text:
        config_text += """

[jobs.job_artifact_indexing]
name = "artifact_indexing"
workers = 8
[jobs.job_artifact_indexing.settings]
catalog_parser_identity = "appsec-review/produced-artifact-catalog/1"
member_extractor_identity = "appsec-review/accepted-archive-member-manifest/1"
member_parser_identity = "appsec-review/archive-member-normalizer/1"
relationship_parser_identity = "appsec-review/produced-artifact-relations/2"
normalizer_identity = "appsec-review/artifact-normalizer/1"
mapping_identity = "appsec-review/receipt-workspace-mapping/1"
[jobs.job_artifact_indexing.steps.load]
workers = 1
[jobs.job_artifact_indexing.steps.load.tasks.accepted_builds]
[jobs.job_artifact_indexing.steps.index]
workers = 8
[jobs.job_artifact_indexing.steps.index.tasks.catalogs]
[jobs.job_artifact_indexing.steps.index.tasks.members]
[jobs.job_artifact_indexing.steps.index.tasks.relationships]
[jobs.job_artifact_indexing.steps.acceptance]
workers = 1
[jobs.job_artifact_indexing.steps.acceptance.tasks.publish_handoff]
"""
    config_path.write_text(config_text, encoding="utf-8")
    config = load_config(config_path)
    target = tmp_path / "target"
    target.mkdir()
    (target / "README.md").write_text("fixture\n", encoding="utf-8")
    for relative, content in (source_files or {}).items():
        path = target / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    snapshot = source_fingerprint(target)
    run_root = config.runtime.runs_dir / RUN_ID
    run_root.mkdir(parents=True)

    specifications = [
        ("build-unit-00000000000000000001", "native", [
            ("build/main.o", "object", b"object-one"),
            ("build/app", "executable", b"\x7fELFapp"),
        ]),
        ("build-unit-00000000000000000002", "dotnet", [
            ("bin/Sample.dll", "managed-assembly", b"MZmanaged"),
        ]),
        ("build-unit-00000000000000000003", "wasm", [
            ("dist/module.wasm", "wasm-module", b"\x00asm\x01\x00\x00\x00"),
        ]),
        ("build-unit-00000000000000000004", "python", [
            ("dist/sample.whl", "wheel", b"PKfixture-wheel"),
        ]),
    ]
    receipts = []
    action_entities = []
    for ordinal, (unit_id, family, artifacts_spec) in enumerate(specifications, 1):
        if family not in build_families:
            continue
        workspace = run_root / "data" / "build" / family / unit_id / "workspace"
        workspace.mkdir(parents=True)
        artifacts = []
        files = {}
        for relative, kind, content in artifacts_spec:
            path = workspace / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            files[relative] = file_sha256(path)
            artifacts.append({**_identity(run_root, path), "workspace_path": relative,
                              "kind": kind, "build_unit_id": unit_id,
                              "mapping": "exact-workspace-path", "mapping_confidence": 1.0})
        manifest_path = workspace.parent / "workspace-manifest.json"
        atomic_json(manifest_path, {"schema": "appsec-review/build-workspace-manifest/1",
                                    "build_unit_id": unit_id, "files": files})
        command_id = f"command-{ordinal}"
        action = LogicalIdentity.derive(EntityKind.BUILD_ACTION, snapshot,
                                         {"build_unit_id": unit_id, "command_id": command_id})
        action_entities.append(EntityRecord(action, command_id, f"{family} build", family,
                                            {"argv_sha256": str(ordinal) * 64}))
        receipt = {
            "schema": "appsec-review/language-build-receipt/1",
            "fingerprint": str(ordinal) * 64,
            "source_fingerprint": snapshot,
            "upstream_handoff_sha256": "a" * 64,
            "build_unit_id": unit_id,
            "family": family,
            "recipe_identity": str(ordinal + 4) * 64,
            "probe_identity": str(ordinal + 5) * 64,
            "image": {"image_id": f"sha256:{str(ordinal + 6) * 64}",
                      "dependency_hashes": {"lock": str(ordinal + 7) * 64}},
            "workspace": workspace.relative_to(run_root).as_posix(),
            "workspace_manifest": _identity(run_root, manifest_path),
            "commands": [{"command_id": command_id, "argv_sha256": str(ordinal) * 64,
                          "image_id": f"sha256:{str(ordinal + 6) * 64}", "role": "build",
                          "tool_kind": "build-driver"}],
            "tool_invocations": [],
            "artifacts": artifacts,
            "gaps": [],
            "terminal_status": "SUCCEEDED",
            "executor_identity": f"fixture-{family}-executor/1",
            "capture_identity": f"fixture-{family}-capture/1",
        }
        if family == "python":
            receipt["package_members"] = [
                {"package_path": "dist/sample.whl", "member": "sample/__init__.py", "size_bytes": 12},
                {"package_path": "dist/sample.whl", "member": "sample-1.0.dist-info/METADATA", "size_bytes": 24},
            ]
        receipts.append(receipt)

    fingerprint = index_fingerprint(
        name="build", target_snapshot=snapshot, producer_artifacts=[{"fixture": True}],
        tool_identity={"fixture": "build-actions"}, parser_identity="fixture/1",
        normalizer_identity="fixture/1", mapping_identity="fixture/1",
    )
    build_path = run_root / "data" / "indices" / "build" / f"{fingerprint}.sqlite"
    shard_id = "fixture-actions" if publish else "language-build-fixture"
    builder = IndexBuilder(build_path, name="build", fingerprint=fingerprint,
                           target_snapshot=snapshot, shard_id=shard_id)
    for entity in action_entities:
        builder.add_entity(entity)
    builder.add_coverage("fixture-actions", "complete")
    built_sha = builder.build()
    build_identity = IndexIdentity("build", INDEX_SCHEMA, built_sha, fingerprint,
                                   build_path.relative_to(run_root).as_posix(),
                                   {"fixture": True} if publish else {
                                       "job": "job_language_build", "unit": "acceptance.fixture"},
                                   (), shard_id)
    manifest_path = run_root / "data" / "indices" / "manifests" / "language-build.json"
    write_manifest(manifest_path, run_id=RUN_ID, target_snapshot=snapshot,
                   target_root=target, indexes=[build_identity])
    manifest_identity = _identity(run_root, manifest_path)

    attempt = run_root / "data" / "jobs" / "job_language_build" / "attempts" / "attempt_0001"
    accepted_path = (attempt / "artifacts" / "language-build" / "accepted-language-builds.json" if publish else
                     run_root / "data/inputs/artifact-fixture/source-language.json")
    accepted_path.parent.mkdir(parents=True)
    atomic_json(accepted_path, {"schema": "appsec-review/language-build-handoff/2",
                                "source_fingerprint": snapshot,
                                "upstream_project_build_handoff_sha256": "a" * 64,
                                "receipts": receipts, "gaps": []})
    accepted_identity = _identity(run_root, accepted_path)
    handoff_path = attempt / "handoff.json"
    from tests.handoff_fixture import write_fixture_handoff
    latest = run_root / "data" / "jobs" / "job_language_build" / "latest.json"
    if publish:
        write_fixture_handoff(run_root, handoff_path, {"source_fingerprint": snapshot, "status": "ACCEPTED",
            "job_id": "job_language_build", "attempt_id": "attempt_0001",
            "outputs": {"acceptance.publish_handoff": {"artifact": accepted_identity,
                                                         "index_manifest": manifest_identity}},
            "artifacts": [accepted_identity, manifest_identity,
                          *(receipt["workspace_manifest"] for receipt in receipts)]})
        imm_actions = run_root / "jobs" / "job_language_build" / "default" / "attempt_0001" / "out" / "build_actions"
        imm_actions.mkdir(parents=True, exist_ok=True)
        (imm_actions / build_path.name).write_bytes(build_path.read_bytes())
        atomic_json(latest, {"handoff_path": handoff_path.relative_to(run_root).as_posix(),
                             "handoff_sha256": file_sha256(handoff_path)})
    return config, target, snapshot, run_root, receipts, accepted_path, handoff_path, latest


@pytest.mark.parametrize("families", [("native",), ("native", "dotnet")])
def test_recorded_build_fixture_can_bound_families_without_changing_receipt_contract(
        tmp_path: Path, families: tuple[str, ...]) -> None:
    _, _, _, root, receipts, accepted_path, handoff_path, _ = _seed(
        tmp_path, build_families=families)
    assert tuple(receipt["family"] for receipt in receipts) == families
    assert all(receipt["schema"] == "appsec-review/language-build-receipt/1" for receipt in receipts)
    accepted = json.loads(accepted_path.read_text(encoding="utf-8"))
    assert accepted["receipts"] == receipts
    handoff = json.loads(handoff_path.read_text(encoding="utf-8"))
    reference = handoff["outputs"]["acceptance.publish_handoff"]["artifact"]
    assert file_sha256(root / reference["path"]) == reference["sha256"]
    assert all(receipt["workspace_manifest"] in handoff["artifacts"] for receipt in receipts)


def test_changed_recorded_receipts_bind_protected_native_inputs_to_framework(tmp_path: Path) -> None:
    _, _, _, root, receipts, accepted, handoff_path, latest = _seed(
        tmp_path, build_families=("native",))
    path = root / "data" / "build" / "protected-commands.json"
    atomic_json(path, {"schema": "appsec-review/protected-compile-commands/1", "rows": []})
    receipts[0]["protected_compile_commands"] = _identity(root, path)
    _publish_changed_language_receipts(root, receipts, accepted, handoff_path, latest)
    handoff = json.loads(handoff_path.read_text(encoding="utf-8"))
    assert receipts[0]["workspace_manifest"] in handoff["artifacts"]
    assert receipts[0]["protected_compile_commands"] in handoff["artifacts"]


def _publish_changed_language_receipts(run_root: Path, receipts: list[dict], accepted_path: Path,
                                       handoff_path: Path, latest: Path) -> None:
    document = json.loads(accepted_path.read_text(encoding="utf-8"))
    document["receipts"] = receipts
    atomic_json(accepted_path, document)
    handoff = json.loads(handoff_path.read_text(encoding="utf-8"))
    identity = _identity(run_root, accepted_path)
    handoff["outputs"]["acceptance.publish_handoff"]["artifact"] = identity
    handoff["artifacts"] = [
        identity, handoff["outputs"]["acceptance.publish_handoff"]["index_manifest"],
        *(receipt["workspace_manifest"] for receipt in receipts
          if isinstance(receipt.get("workspace_manifest"), dict)),
        *(receipt["protected_compile_commands"] for receipt in receipts
          if isinstance(receipt.get("protected_compile_commands"), dict)),
    ]
    atomic_json(handoff_path.parent / "result.json", {
        "status": handoff["completion_status"], "outputs": handoff["outputs"],
    })
    from tests.handoff_fixture import write_fixture_handoff
    write_fixture_handoff(run_root, handoff_path, handoff)
    idx_ref = handoff["outputs"]["acceptance.publish_handoff"].get("index_manifest")
    if isinstance(idx_ref, dict) and isinstance(idx_ref.get("path"), str):
        mdoc = json.loads((run_root / idx_ref["path"]).read_text(encoding="utf-8"))
        imm_actions = run_root / "jobs" / "job_language_build" / "default" / "attempt_0001" / "out" / "build_actions"
        imm_actions.mkdir(parents=True, exist_ok=True)
        for idx_item in mdoc.get("indexes", ()):
            sp = run_root / idx_item["relative_path"]
            if sp.is_file():
                (imm_actions / sp.name).write_bytes(sp.read_bytes())
    atomic_json(latest, {"handoff_path": handoff_path.relative_to(run_root).as_posix(),
                         "handoff_sha256": file_sha256(handoff_path)})


@pytest.mark.parametrize("scenario", [
    "missing-dispatch", "missing-releases", "missing-image", "blocked-dependency",
    "worker-failed", "product-rejected", "NOT_APPLICABLE", "NOT_REQUESTED",
    "SKIPPED_NA", "SKIPPED_POLICY",
])
def test_iteration_terminal_receipts_cross_accepted_artifact_index(
        tmp_path: Path, scenario: str, monkeypatch: pytest.MonkeyPatch) -> None:
    from appsec_review.jobs import build_topology_artifacts
    from appsec_review.jobs.build_iterations import BuildIterations, IterationOutcome, selected_graph
    from appsec_review.jobs.job_language_build.job import upstream_build_failure_receipt
    from tests.unit.job_build_iteration.support import RELEASES, fixture

    from appsec_review.jobs.build_topology import index_refinement, refine_build_topology

    monkeypatch.setattr(build_topology_artifacts, "guard_cache_action", lambda *_a, **_k: {})
    monkeypatch.setattr(build_topology_artifacts, "guard_action", lambda *_a, **_k: {})
    _, documents, _, _, dispatches = fixture(tmp_path / "scheduler", ambiguous=True)
    monkeypatch.setattr(
        BuildIterations,
        "_refinement_index",
        lambda self, _uid: index_refinement(
            self.topology, refine_build_topology(self.graph, dispatches), index=self.topology
        ),
    )
    config, target, snapshot, run, _, accepted_path, handoff_path, latest = _seed(
        tmp_path, source_files=documents, build_families=())
    graph = selected_graph(dispatches, source_fingerprint=snapshot, relationships=[], variants={})
    dispositions = {item["root"]: item["disposition"] for item in graph["nodes"]}
    assert dispositions["unsupported"] == "independent"
    assert dispositions["unresolved"] == "unresolved"
    unsupported_unit = next(item for item in dispatches if item["root"] == "unsupported")
    selected = [item for item in dispatches if dispositions[item["root"]] == "independent" and item["root"] != "unsupported"]
    omitted = {
        unsupported_unit["build_unit_id"]: upstream_build_failure_receipt(
            {**unsupported_unit, "terminal_status": "NOT_APPLICABLE", "gaps": ["unsupported"]}, {})
    }
    releases = RELEASES
    if scenario == "missing-dispatch":
        selected = []
    elif scenario == "missing-releases":
        releases = {}
    elif scenario == "missing-image":
        selected = [{**item, "image": {"image_id": ""}} for item in selected]
    elif scenario in {"blocked-dependency", "NOT_APPLICABLE", "NOT_REQUESTED", "SKIPPED_NA",
                      "SKIPPED_POLICY"}:
        producer = next(item for item in selected if item["root"] == "a")
        selected = [item for item in selected if item["root"] != "a"]
        receipt = upstream_build_failure_receipt(
            {**producer, "terminal_status": "FAILED", "gaps": ["image preparation failed"]}, {})
        if scenario != "blocked-dependency":
            receipt.update(terminal_status=scenario, gaps=[])
        omitted[receipt["build_unit_id"]] = receipt
    scheduler = BuildIterations(
        run, target, graph, selected, configuration={"fixture": 1}, releases=releases,
        execution_identity="fixture/1", output_policy_identity="outputs/1", omitted_receipts=omitted)
    worker = Mock()
    invoke = Mock()
    if scenario in {"worker-failed", "product-rejected"}:
        def execute(request, _run_id):
            receipt = scheduler._gap(request["node_id"], "worker failure", failed=True)
            if scenario == "product-rejected":
                receipt.update(terminal_status="SUCCEEDED", artifacts=[{"path": "partial-output"}])
            return IterationOutcome(receipt, (), True)
        worker = Mock(side_effect=execute)
        invoke = Mock(side_effect=lambda ref, _label, execute: execute(ref, "fixture-worker"))
    result = scheduler.run(worker, invoke=invoke)
    if scenario not in {"worker-failed", "product-rejected"}:
        worker.assert_not_called()
        invoke.assert_not_called()
    receipts = result["receipts"]
    assert len(receipts) == 4
    assert not any(item["terminal_status"] == "SUCCEEDED" for item in receipts)
    assert all(item["artifacts"] == [] and item["commands"] == [] for item in receipts)
    if scenario == "product-rejected":
        from appsec_review.jobs.build_iterations import read_reference
        prepared_paths = sorted((run / "data/build/iterations/prepared").glob("*.json"))
        assert prepared_paths
        prepared_path = prepared_paths[0]
        prepared = read_reference(run, json.loads(prepared_path.read_bytes())["prepared"])
        original = read_reference(run, prepared["receipt"])
        assert original["terminal_status"] == "SUCCEEDED"
        assert original["artifacts"] == [{"path": "partial-output"}]
    _publish_changed_language_receipts(run, receipts, accepted_path, handoff_path, latest)
    outcome = GraphRunner(config, [build_job()]).run(
        target_root=target, source_fingerprint=snapshot, run_id=RUN_ID)
    assert outcome["status"] == "COMPLETED_WITH_GAPS"
    accepted = load_accepted_artifact_index(run)
    assert accepted["artifact_count"] == 0
    assert all(f"{item['build_unit_id']}: {gap}" in accepted["gaps"]
               for item in receipts for gap in item["gaps"])


@pytest.mark.parametrize("retained", [False, True], ids=["workspace", "retained"])
def test_accepted_artifact_index_preserves_workspace_and_retained_locations(
        tmp_path: Path, retained: bool) -> None:
    from appsec_review.storage.shared import put_file

    config, target, snapshot, run, receipts, accepted_path, handoff_path, latest = _seed(
        tmp_path, build_families=("native",))
    if retained:
        for artifact in receipts[0]["artifacts"]:
            artifact.update(put_file(run, run / artifact["path"]))
    _publish_changed_language_receipts(run, receipts, accepted_path, handoff_path, latest)
    GraphRunner(config, [build_job()]).run(
        target_root=target, source_fingerprint=snapshot, run_id=RUN_ID)
    accepted = load_accepted_artifact_index(run)
    assert accepted["artifact_count"] == 2
    assert set(accepted["gaps"]) == {
        "accepted target artifact intake is unavailable",
        "build/app: producing action mapping is ambiguous",
        "build/main.o: producing action mapping is ambiguous",
    }


@pytest.mark.parametrize("mutation", [
    "missing-schema", "invalid-schema", "duplicate-unit", "wrong-snapshot", "invalid-artifacts",
    "failed-artifacts", "missing-manifest", "missing-manifest-entry", "wrong-manifest-entry",
    "hash", "size", "missing-size", "arbitrary-path", "noncanonical-path", "wrong-object-name",
    "outside-run", "symlink-file", "symlink-parent", "symlink-outside",
])
def test_accepted_reader_rejects_malformed_or_unbound_retained_receipts(
        tmp_path: Path, mutation: str) -> None:
    from appsec_review.storage.shared import put_file

    config, target, snapshot, run, receipts, accepted_path, handoff_path, latest = _seed(
        tmp_path, build_families=("native",))
    receipt = receipts[0]
    artifact = receipt["artifacts"][0]
    original = run / artifact["path"]
    artifact.update(put_file(run, original))
    blob = run / artifact["path"]
    if mutation == "missing-schema":
        receipt.pop("schema")
    elif mutation == "invalid-schema":
        receipt["schema"] = "appsec-review/language-build-receipt/unknown"
    elif mutation == "duplicate-unit":
        receipts.append(dict(receipt))
    elif mutation == "wrong-snapshot":
        receipt["source_fingerprint"] = "0" * 64
    elif mutation == "invalid-artifacts":
        receipt["artifacts"] = {}
    elif mutation == "failed-artifacts":
        receipt["terminal_status"] = "FAILED"
    elif mutation == "missing-manifest":
        receipt.pop("workspace_manifest")
    elif mutation in {"missing-manifest-entry", "wrong-manifest-entry"}:
        manifest_path = run / receipt["workspace_manifest"]["path"]
        manifest = json.loads(manifest_path.read_bytes())
        if mutation == "missing-manifest-entry":
            del manifest["files"][artifact["workspace_path"]]
        else:
            manifest["files"][artifact["workspace_path"]] = "0" * 64
        atomic_json(manifest_path, manifest)
        receipt["workspace_manifest"] = _identity(run, manifest_path)
    elif mutation == "hash":
        blob.write_bytes(b"tampered")
    elif mutation == "size":
        artifact["size_bytes"] += 1
    elif mutation == "missing-size":
        artifact.pop("size_bytes")
    elif mutation in {"arbitrary-path", "wrong-object-name"}:
        copy = run / ("data/arbitrary-output" if mutation == "arbitrary-path"
                      else "data/shared/objects/" + "0" * 64)
        shutil.copyfile(blob, copy)
        artifact["path"] = copy.relative_to(run).as_posix()
    elif mutation == "noncanonical-path":
        artifact["path"] = artifact["path"].replace("/objects/", "//objects/")
    elif mutation == "outside-run":
        outside = tmp_path / "outside-output"
        shutil.copyfile(blob, outside)
        artifact["path"] = str(outside.resolve())
    elif mutation == "symlink-file":
        blob.unlink()
        blob.symlink_to(original)
    elif mutation == "symlink-parent":
        objects = blob.parent
        moved = objects.with_name("moved-objects")
        objects.rename(moved)
        objects.symlink_to(moved, target_is_directory=True)
    elif mutation == "symlink-outside":
        outside = tmp_path / "outside-output"
        shutil.copyfile(blob, outside)
        blob.unlink()
        blob.symlink_to(outside)
    _publish_changed_language_receipts(run, receipts, accepted_path, handoff_path, latest)
    job = build_job()
    runner = JobRunner(config)
    claim = runner.begin_attempt(
        job, run_id=RUN_ID, target_root=target, source_fingerprint=snapshot,
        upstream_handoffs={"job_language_build": file_sha256(handoff_path)})
    with pytest.raises(ValueError, match="schema|duplicate|snapshot|artifact|manifest"):
        runner.execute_or_reuse_unit(job, claim, "load.accepted_builds")


@pytest.mark.parametrize("family, observation_count", (("rust", 3), ("native", 3),
                                                       ("native", 501)))
def test_repeated_link_observations_produce_one_relation_with_provenance(
    tmp_path: Path, family: str, observation_count: int,
) -> None:
    config, target, snapshot, run_root, receipts, accepted_path, handoff_path, latest = _seed(tmp_path)
    receipt = receipts[0]
    receipt["family"] = family
    source, output = receipt["artifacts"]
    base_tools = ("cc", "collect2", "rust-lld") if family == "rust" else ("cc", "collect2", "ld")
    tools = (*base_tools, *(f"ld-{index}" for index in range(3, observation_count)))
    receipt["tool_invocations"] = [{
        "tool": tool, "tool_kind": "linker-driver" if index == 0 else "linker",
        "origin": f"execution-capture:command-001:event-{index}",
        "mapping_confidence": 1.0,
        "outputs": [{"workspace_path": output["workspace_path"], "sha256": output["sha256"]}],
        "inputs": [{"workspace_path": source["workspace_path"], "sha256": source["sha256"],
                    "mapping_confidence": 1.0}],
    } for index, tool in enumerate(tools)]
    _publish_changed_language_receipts(run_root, receipts, accepted_path, handoff_path, latest)

    GraphRunner(config, [build_job()]).run(target_root=target, source_fingerprint=snapshot,
                                            run_id=RUN_ID)
    output_id = canonical_artifact_identity(snapshot, receipt["build_unit_id"], output).value
    shard_id = f"relations-{receipt['build_unit_id']}-0000"
    shard = next(item for item in RetrievalCore(config.runtime.runs_dir, RUN_ID).manifest["indexes"]
                 if item["shard_id"] == shard_id)
    assert shard["producer"]["build_unit_id"] == receipt["build_unit_id"]
    assert (shard["producer"]["batch"], shard["producer"]["batch_count"]) == (0, 1)
    with sqlite3.connect(run_root / shard["relative_path"]) as database:
        rows = database.execute("SELECT payload_json FROM relations WHERE kind='LINKS_INTO' "
                                "AND target_id=?", (output_id,)).fetchall()
        declared = json.loads(database.execute(
            "SELECT value FROM metadata WHERE key='relation_kind_counts'").fetchone()[0])
    assert len(rows) == declared["LINKS_INTO"] == 1
    payload = json.loads(rows[0][0])
    observations = payload["observations"]
    assert payload["observation_count"] == observation_count
    assert [item["tool"] for item in observations] == list(tools[:500])
    assert [item["invocation_index"] for item in observations] == list(range(min(observation_count, 500)))
    gaps = load_accepted_artifact_index(run_root)["gaps"]
    assert any("link provenance exceeds 500 observations" in gap for gap in gaps) == (
        observation_count > 500)


def test_node_catalog_payload_preserves_source_identity_and_exact_producing_action(tmp_path: Path) -> None:
    config, target, snapshot, run_root, receipts, accepted_path, handoff_path, latest = _seed(tmp_path)
    receipt = receipts[0]
    receipt["family"] = "node"
    artifact = receipt["artifacts"][1]
    artifact.update({
        "kind": "generated-code", "artifact_origin": "build-output",
        "source_map": {"sources": ["../src/index.ts"], "source_identities": [{
            "declared_path": "../src/index.ts", "workspace_path": "src/index.ts",
            "sha256": "f" * 64, "size_bytes": 12, "mapping": "source-map",
            "mapping_confidence": 1.0,
        }], "source_root": "", "file": "app.js"},
    })
    receipt["artifacts"] = [artifact]
    command = receipt["commands"][0]
    receipt["tool_invocations"] = [{
        "tool": "webpack", "tool_kind": "bundler", "argv_sha256": command["argv_sha256"],
        "mapping_confidence": 1.0,
        "outputs": [{"workspace_path": artifact["workspace_path"], "sha256": artifact["sha256"]}],
        "inputs": [], "origin": "accepted-recipe",
    }]
    _publish_changed_language_receipts(run_root, receipts, accepted_path, handoff_path, latest)

    GraphRunner(config, [build_job()]).run(target_root=target, source_fingerprint=snapshot,
                                            run_id=RUN_ID)

    identity = canonical_artifact_identity(snapshot, receipt["build_unit_id"], artifact).value
    result = RetrievalCore(config.runtime.runs_dir, RUN_ID).query_artifacts(artifact_identity=identity)
    assert result["results"][0]["payload"]["artifact_origin"] == "build-output"
    assert result["results"][0]["payload"]["source_map"]["source_identities"][0][
        "workspace_path"] == "src/index.ts"
    relation_shard = next(item for item in RetrievalCore(config.runtime.runs_dir, RUN_ID).manifest["indexes"]
                          if item["shard_id"] == f"relations-{receipt['build_unit_id']}-0000")
    with sqlite3.connect(run_root / relation_shard["relative_path"]) as database:
        relation = database.execute(
            "SELECT exact, confidence, ambiguity FROM relations WHERE kind='GENERATED_FROM' "
            "AND source_id=?", (identity,)
        ).fetchone()
    assert relation == (1, 1.0, None)


def test_mixed_language_partition_resume_selective_invalidation_and_retrieval(tmp_path: Path) -> None:
    config, target, snapshot, run_root, receipts, accepted_path, handoff_path, latest = _seed(tmp_path)
    job = build_job()
    runner = JobRunner(config)
    claim = runner.begin_attempt(job, run_id=RUN_ID, target_root=target, source_fingerprint=snapshot,
                                 upstream_handoffs={"job_language_build": file_sha256(handoff_path)})
    runner.execute_or_reuse_unit(job, claim, "load.accepted_builds")
    catalogs = runner.execute_or_reuse_unit(job, claim, "index.catalogs")
    assert catalogs["shard_count"] == 5
    restarted_catalogs = runner.execute_or_reuse_unit(job, claim, "index.catalogs")
    assert [item["fingerprint"] for item in restarted_catalogs["indexes"]] == [
        item["fingerprint"] for item in catalogs["indexes"]]
    runner.execute_or_reuse_unit(job, claim, "index.members")
    runner.execute_or_reuse_unit(job, claim, "index.relationships")
    runner.execute_or_reuse_unit(job, claim, "acceptance.publish_handoff")
    runner.finalize_attempt(job, claim)

    accepted = load_accepted_artifact_index(run_root)
    # 5 catalogs, 1 members shard (one package unit) and 1 relations batch per build unit.
    assert accepted["artifact_count"] == 5 and accepted["artifact_shard_count"] == 10
    core = RetrievalCore(config.runtime.runs_dir, RUN_ID)
    expected_kinds = {"object_file", "executable", "managed_assembly", "wasm_module", "package",
                      "archive_member"}
    mixed = [item for kind in expected_kinds for item in
             core.find(kind=kind, indexes=("artifacts",), limit=100)["results"]]
    assert {item["kind"] for item in mixed} >= expected_kinds
    package = next(item for item in mixed if item["kind"] == "package")
    trace = core.trace(identity=package["identity"], relations=("CONTAINS",), depth=1)
    assert len(trace["results"]) == 2
    coverage = core.coverage(indexes=("artifacts",))
    assert coverage["results"] and any("ambiguous" in gap for gap in coverage["coverage_gaps"])

    reused_run = GraphRunner(config, [job]).run(target_root=target, source_fingerprint=snapshot,
                                                 run_id=RUN_ID)
    assert reused_run["jobs"]["job_artifact_indexing"].get("reused") is True
    first_fps = {item["shard_id"]: item["fingerprint"] for item in core.manifest["indexes"]
                 if item["name"] == "artifacts"}
    resumed = GraphRunner(config, [job]).run(target_root=target, source_fingerprint=snapshot,
                                              run_id=RUN_ID, force_from="job_artifact_indexing")
    result_path = Path(resumed["jobs"]["job_artifact_indexing"]["attempt_root"]) / "result.json"
    outputs = json.loads(result_path.read_text(encoding="utf-8"))["outputs"]
    assert outputs["index.catalogs"]["shard_count"] == 5
    assert outputs["index.members"]["shard_count"] == 1
    assert outputs["index.relationships"]["shard_count"] == 4
    second_fps = {item["shard_id"]: item["fingerprint"] for item in RetrievalCore(
        config.runtime.runs_dir, RUN_ID).manifest["indexes"] if item["name"] == "artifacts"}
    assert second_fps == first_fps

    before_indexes = {item["shard_id"]: item for item in RetrievalCore(
        config.runtime.runs_dir, RUN_ID).manifest["indexes"] if item["name"] == "artifacts"}
    before = {shard_id: item["fingerprint"] for shard_id, item in before_indexes.items()}
    changed = receipts[0]["artifacts"][0]
    old_relation_shard = f"relations-{receipts[0]['build_unit_id']}-0000"
    old_relation_index = before_indexes[old_relation_shard]
    old_relation_path = (run_root / old_relation_index["relative_path"]).resolve()
    old_relation_bytes = old_relation_path.read_bytes()
    assert file_sha256(old_relation_path) == old_relation_index["sha256"]
    with sqlite3.connect(f"{old_relation_path.resolve().as_uri()}?mode=ro&immutable=1", uri=True) as database:
        metadata = dict(database.execute("SELECT key, value FROM metadata"))
    assert {key: metadata[key] for key in ("name", "schema", "fingerprint", "shard_id", "target_snapshot")} == {
        "name": "artifacts", "schema": INDEX_SCHEMA, "fingerprint": old_relation_index["fingerprint"],
        "shard_id": old_relation_shard, "target_snapshot": snapshot,
    }
    changed_path = run_root / changed["path"]
    if changed_path.parent.exists():
        changed_path.parent.chmod(0o755)
    if changed_path.exists():
        changed_path.chmod(0o644)
    changed_path.write_bytes(b"object-two")
    changed["sha256"] = file_sha256(changed_path)
    changed["size_bytes"] = changed_path.stat().st_size
    workspace_manifest = run_root / receipts[0]["workspace_manifest"]["path"]
    manifest_doc = json.loads(workspace_manifest.read_text(encoding="utf-8"))
    manifest_doc["files"][changed["workspace_path"]] = changed["sha256"]
    if workspace_manifest.parent.exists():
        workspace_manifest.parent.chmod(0o755)
    if workspace_manifest.exists():
        workspace_manifest.chmod(0o644)
    atomic_json(workspace_manifest, manifest_doc)
    receipts[0]["workspace_manifest"] = _identity(run_root, workspace_manifest)
    _publish_changed_language_receipts(run_root, receipts, accepted_path, handoff_path, latest)
    GraphRunner(config, [job]).run(target_root=target, source_fingerprint=snapshot,
                                    run_id=RUN_ID, force_from="job_artifact_indexing")
    after = {item["shard_id"]: item["fingerprint"] for item in RetrievalCore(
             config.runtime.runs_dir, RUN_ID).manifest["indexes"] if item["name"] == "artifacts"}
    changed_shards = {key for key in before if before[key] != after.get(key)}
    assert changed_shards == {
        "catalog-build-unit-00000000000000000001-object_file",
        old_relation_shard,
    }
    assert old_relation_path.read_bytes() == old_relation_bytes
    assert file_sha256(old_relation_path) == old_relation_index["sha256"]


def test_tamper_corruption_and_concurrent_reuse_stop_or_reuse_safely(tmp_path: Path) -> None:
    config, target, snapshot, run_root, *_ = _seed(tmp_path)
    job = build_job()
    GraphRunner(config, [job]).run(target_root=target, source_fingerprint=snapshot, run_id=RUN_ID)
    accepted = load_accepted_artifact_index(run_root)
    assert accepted["artifact_shard_count"]

    concurrent_path = run_root / "data" / "indices" / "artifacts" / "concurrent.sqlite"
    builders = [IndexBuilder(concurrent_path, name="artifacts", fingerprint="f" * 64,
                             target_snapshot=snapshot, shard_id="concurrent") for _ in range(2)]
    for builder in builders:
        builder.add_coverage("concurrency", "complete")
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda builder: _finish_shard(builder, concurrent_path), builders))
    assert {reused for _sha, reused in outcomes} == {False, True}
    assert len({sha for sha, _reused in outcomes}) == 1

    core = RetrievalCore(config.runtime.runs_dir, RUN_ID)
    shard = next(item for item in core.manifest["indexes"] if item["name"] == "artifacts")
    path = run_root / shard["relative_path"]
    path.parent.chmod(0o755)
    path.chmod(0o644)
    path.write_bytes(b"corrupt")
    from appsec_review.retrieval.core import RetrievalIntegrityError
    with pytest.raises((ValueError, RetrievalIntegrityError), match="integrity|corrupt|closure|database"):
        RetrievalCore(config.runtime.runs_dir, RUN_ID)


def test_captured_invocation_parent_attributes_outputs_and_unproduced_artifacts_stay_ambiguous(
        tmp_path: Path) -> None:
    config, target, snapshot, run_root, receipts, accepted_path, handoff_path, latest = _seed(tmp_path)
    receipt = receipts[0]
    obj, executable = receipt["artifacts"]
    command_id = receipt["commands"][0]["command_id"]
    # The capture of command 1 observed the compiler naming the object; nothing named the
    # executable, which must stay an ambiguous producer mapping rather than be attributed.
    receipt["tool_invocations"] = [{
        "tool": "cc", "tool_kind": "compiler", "parent_command_id": command_id,
        "origin": "execution-capture:command-001:event-7", "argv_sha256": "c" * 64,
        "mapping_confidence": 1.0, "inputs": [],
        "outputs": [{"workspace_path": obj["workspace_path"], "sha256": obj["sha256"]}],
    }]
    _publish_changed_language_receipts(run_root, receipts, accepted_path, handoff_path, latest)

    GraphRunner(config, [build_job()]).run(target_root=target, source_fingerprint=snapshot, run_id=RUN_ID)
    manifest = RetrievalCore(config.runtime.runs_dir, RUN_ID).manifest["indexes"]

    def relations(artifact):
        identity = canonical_artifact_identity(snapshot, receipt["build_unit_id"], artifact).value
        shard = next(item for item in manifest
                     if item["shard_id"] == f"relations-{receipt['build_unit_id']}-0000")
        with sqlite3.connect(run_root / shard["relative_path"]) as database:
            return database.execute(
                "SELECT exact, confidence, ambiguity FROM relations WHERE kind='GENERATED_FROM' "
                "AND source_id=?", (identity,)).fetchall()

    assert relations(obj) == [(1, 1.0, None)]
    assert relations(executable) == [
        (0, 0.25, "receipt did not attribute the artifact to a unique producing action")]
    gaps = load_accepted_artifact_index(run_root)["gaps"]
    assert f"{executable['workspace_path']}: producing action mapping is ambiguous" in gaps
    assert not any(obj["workspace_path"] in gap for gap in gaps)
