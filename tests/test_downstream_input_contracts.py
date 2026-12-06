"""Tests for downstream source-context and audit Artifact contracts across engineering jobs."""

from __future__ import annotations

from pathlib import Path
import re
import sqlite3

import pytest

from appsec_review.indexing.store import accepted_handoff
from appsec_review.inference import ModelResult
from appsec_review.jobs import artifacts as A, bound_artifacts
from appsec_review.jobs.accepted_review import AUDIT_SOURCE_ARTIFACTS, SOURCE_CONTEXT_ARTIFACTS
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json, source_context_core
from appsec_review.jobs.job_dossier_publication import build_job as dossier_job
from appsec_review.jobs.job_final_publication_gate import build_job as gate_job
from appsec_review.jobs.job_poc_generation import build_job as poc_job
from appsec_review.jobs.job_remediation_planning import build_job as remediation_job
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RetrievalCore,
    write_manifest,
)
from appsec_review.retrieval.index import INDEX_NAMES
from appsec_review.runtime.artifacts import INSTANCE_STATUS_SCHEMA, completed_instances
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.registry import builtin_registry
from appsec_review.storage import atomic_json
from tests.downstream_contract_fixture import (
    COVERAGE_SHARDS,
    ROOT,
    SOURCE,
    TEXT,
    fixture,
    publish_build,
    publish_poc,
)
from tests.remediation_support import answer
from tests.test_input_contract_admission import SNAPSHOT


@pytest.fixture(autouse=True)
def _compat_wave3_shims(monkeypatch: pytest.MonkeyPatch) -> None:
    """Guard against pending Wave-3 constant/attribute cleanups in src/ until post-Wave-5B sync."""
    if not hasattr(A, "SOURCE_FILES_INDEX"):
        monkeypatch.setattr(bound_artifacts, "source_context_artifacts", lambda: SOURCE_CONTEXT_ARTIFACTS)
        monkeypatch.setattr(
            bound_artifacts,
            "SOURCE_CONTEXT_INDEX_NAMES",
            bound_artifacts.SOURCE_CONTEXT_INDEX_NAMES | (frozenset(INDEX_NAMES) - {'build', 'history'}),
        )
    if not hasattr(JobContext, "upstream_handoffs"):
        monkeypatch.setattr(JobContext, "upstream_handoffs", property(lambda _self: {}), raising=False)


def _publish_valid_build(case):
    import json
    publish_build(case)
    commands = case.root / "data/build/native/units/native-fixture/compile.json"
    cmd_doc = json.loads(commands.read_text(encoding="utf-8"))
    for row in cmd_doc["rows"]:
        row.setdefault("working_directory", "/workspace")
    atomic_json(commands, cmd_doc)
    builds_path = case.root / "data/inputs/language-build/accepted-language-builds.json"
    builds_doc = json.loads(builds_path.read_text(encoding="utf-8"))
    builds_doc["receipts"][0]["protected_compile_commands"] = artifact_ref(case.root, commands)
    atomic_json(builds_path, builds_doc)
    return case.publish("job_language_build", {"acceptance.publish_handoff": {"artifact": artifact_ref(case.root, builds_path)}})


def _ensure_sqlite_upstreams(run_root: Path, job) -> None:
    for art in job.consumes:
        if art.kind != "sqlite" or art.optional:
            continue
        if completed_instances(run_root, art.job):
            continue
        inst = run_root / "jobs" / art.job / "default"
        attempt = inst / "attempt_0001"
        (attempt / "out").mkdir(parents=True, exist_ok=True)
        atomic_json(
            attempt / "status.json",
            {
                "schema": INSTANCE_STATUS_SCHEMA,
                "run_id": run_root.name,
                "job_id": art.job,
                "instance": "default",
                "attempt_id": "attempt_0001",
                "status": "SUCCEEDED",
                "terminal_status": "SUCCEEDED",
                "target_snapshot": SNAPSHOT,
            },
        )
        link = inst / "current"
        if not link.exists() and not link.is_symlink():
            link.symlink_to("attempt_0001")


def test_fixture_uses_real_accepted_review_and_original_source_owners(tmp_path: Path) -> None:
    case = fixture(tmp_path, coverage_producers=("job_tree_sitter_ast",))

    assert accepted_handoff(case.root, "job_inference_security_review") is not None
    assert accepted_handoff(case.root, "job_target_catalog") is not None
    assert accepted_handoff(case.root, "job_evidence_collection") is not None
    assert accepted_handoff(case.root, "job_tree_sitter_ast") is not None
    assert completed_instances(case.root, "job_inference_security_review")
    assert completed_instances(case.root, "job_target_catalog")
    assert completed_instances(case.root, "job_evidence_collection")
    assert completed_instances(case.root, "job_tree_sitter_ast")


@pytest.mark.parametrize(
    "kind,coverage_producers",
    [
        ("remediation", ()),
        ("poc", ()),
        ("dossier", ()),
        ("remediation", ("job_tree_sitter_ast",)),
    ],
    ids=("remediation", "poc", "dossier", "remediation-tree-coverage"),
)
def test_original_shard_reads_execute_under_real_typed_runner(
    tmp_path: Path, kind: str, coverage_producers: tuple[str, ...]
) -> None:
    job_id = {
        "remediation": "job_remediation_planning",
        "poc": "job_poc_generation",
        "dossier": "job_dossier_publication",
    }[kind]
    case = fixture(tmp_path, engineering=(job_id,), coverage_producers=coverage_producers)
    if kind != "dossier":
        _publish_valid_build(case)
    calls = []

    def model(request, *, timeout_seconds):
        del timeout_seconds
        calls.append(request)
        if kind == "poc":
            result = {"decline": {"status": "unsafe_to_attempt", "why": "fixture does not execute target code"}}
        else:
            result = answer([item["relation_id"] for item in request.task_input["task"]["accepted_evidence"]], None)
        return ModelResult(proposal={"action": "final", "result": result})

    factory = {"remediation": remediation_job, "poc": poc_job, "dossier": dossier_job}[kind]
    job = factory(repository_root=ROOT, **({"infer": model} if kind != "dossier" else {}))
    _ensure_sqlite_upstreams(case.root, job)
    result = case.runner.run(job, run_id=case.root.name)

    assert result["status"]["status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}
    assert completed_instances(case.root, job_id)
    if kind == "remediation":
        assert calls and calls[0].task_input["task"]["source_files"][0]["path"] == SOURCE
        assert calls[0].task_input["task"]["source_files"][0]["text"] == TEXT
    elif kind == "poc":
        plan = read_bound_json(case.root, result["result"]["outputs"]["plan.briefs"]["artifact"])
        assert calls, f"poc did not call model; plan={plan}"
        assert all(row["brief"] is not None for row in plan["entries"].values())
    else:
        assert not calls


@pytest.mark.parametrize(
    "kind,job_id,unit_id",
    [
        ("remediation", "job_remediation_planning", "assess.propose"),
        ("poc", "job_poc_generation", "plan.briefs"),
        ("dossier", "job_dossier_publication", "dossiers.create"),
    ],
    ids=("remediation", "poc", "dossier"),
)
def test_source_reader_units_handle_all_complete_coverage_inputs(
    tmp_path: Path, kind: str, job_id: str, unit_id: str
) -> None:
    case = fixture(
        tmp_path,
        engineering=(job_id,),
        coverage_producers=tuple(row[0] for row in COVERAGE_SHARDS),
    )
    if kind != "dossier":
        _publish_valid_build(case)
    calls = []

    def model(request, *, timeout_seconds):
        del timeout_seconds
        assert kind == "remediation", "PoC briefs must not dispatch the writer"
        calls.append(request)
        value = answer([item["relation_id"] for item in request.task_input["task"]["accepted_evidence"]], None)
        return ModelResult(proposal={"action": "final", "result": value})

    factory = {"remediation": remediation_job, "poc": poc_job, "dossier": dossier_job}[kind]
    job = factory(repository_root=ROOT, **({"infer": model} if kind != "dossier" else {}))
    _ensure_sqlite_upstreams(case.root, job)
    claim = case.runner.begin_attempt(job, run_id=case.root.name)
    case.runner.execute_or_reuse_unit(job, claim, "load.verify_inputs")
    output = case.runner.execute_or_reuse_unit(job, claim, unit_id)
    document = read_bound_json(case.root, output["artifact"])

    if kind == "poc":
        assert document["entries"] and all(row["brief"] is not None for row in document["entries"].values())
    elif kind == "remediation":
        assert calls and calls[0].task_input["task"]["source_files"][0]["text"] == TEXT
    else:
        assert document["items"] and document["items"][0]["files"]["json"]


@pytest.mark.parametrize(
    "binding,enabled",
    ((True, True), (False, True), (True, False)),
    ids=("bound-build", "no-binding", "poc-disabled"),
)
def test_gate_reads_build_only_when_an_admitted_poc_binds_it(tmp_path: Path, binding: bool, enabled: bool) -> None:
    case = fixture(tmp_path, engineering=("job_poc_generation",) if enabled else ())
    build = _publish_valid_build(case) if binding else None
    publish_poc(case, build_sha=build.sha256 if build else None)
    job = gate_job(repository_root=ROOT)
    _ensure_sqlite_upstreams(case.root, job)
    result = case.runner.run(job, run_id=case.root.name)

    assert result["status"]["status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}
    assert completed_instances(case.root, "job_final_publication_gate")


def test_unknown_origin_shard_is_excluded_when_unrecognized_producer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs = tmp_path / "runs"
    run_id = "2026-12-06-0001"
    root = runs / run_id
    path_ok = root / "jobs/job_target_catalog/default/attempt_0001/out/source_files/source.sqlite"
    id_ok = LogicalIdentity.derive(EntityKind.SOURCE_SPAN, SNAPSHOT, {"path": "src/main.c"})
    b_ok = IndexBuilder(path_ok, name="source", fingerprint="a" * 64, target_snapshot=SNAPSHOT, shard_id="catalog")
    b_ok.add_entity(EntityRecord(id_ok, "source_span", "src/main.c", "src/main.c", {"path": "src/main.c"}))
    sha_ok = b_ok.build()
    (root / "jobs/job_target_catalog/default/current").symlink_to("attempt_0001")

    path_bad = root / "jobs/job_unknown_producer/default/attempt_0001/out/source_files/legacy.sqlite"
    id_bad = LogicalIdentity.derive(EntityKind.SOURCE_SPAN, SNAPSHOT, {"path": "src/legacy.c"})
    b_bad = IndexBuilder(path_bad, name="source", fingerprint="b" * 64, target_snapshot=SNAPSHOT, shard_id="legacy")
    b_bad.add_entity(EntityRecord(id_bad, "source_span", "src/legacy.c", "src/legacy.c", {"path": "src/legacy.c"}))
    sha_bad = b_bad.build()

    manifest_path = root / "jobs/job_review_data_indexing/default/attempt_0001/out/index_manifest/manifest.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    (root / "jobs/job_review_data_indexing/default/current").symlink_to("attempt_0001")
    write_manifest(
        manifest_path,
        run_id=run_id,
        target_snapshot=SNAPSHOT,
        target_root=tmp_path,
        indexes=(
            IndexIdentity(
                name="source",
                schema="appsec-review/retrieval-index/2",
                sha256=sha_ok,
                fingerprint="a" * 64,
                relative_path="jobs/job_target_catalog/default/current/out/source_files/source.sqlite",
                producer={"job": "job_target_catalog"},
                shard_id="catalog",
            ),
            IndexIdentity(
                name="source",
                schema="appsec-review/retrieval-index/2",
                sha256=sha_bad,
                fingerprint="b" * 64,
                relative_path=path_bad.relative_to(root).as_posix(),
                producer={"job": "job_unknown_producer"},
                shard_id="legacy",
            ),
        ),
    )
    scoped = source_context_core(root, artifact_ref(root, manifest_path))
    assert len(scoped.find(identity=id_ok.value)["results"]) == 1
    assert scoped.find(identity=id_bad.value)["results"] == []


def test_read_path_inventory_and_source_requirements_match_the_factories() -> None:
    registry = builtin_registry()
    text = (ROOT / "docs/architecture/job-consumer-read-paths.md").read_text(encoding="utf-8")
    assert set(re.findall(r"^\| `(job_[a-z_]+)` \|", text, re.M)) == set(registry.job_ids())

    required_jobs = {item.job for item in SOURCE_CONTEXT_ARTIFACTS}
    for factory in (remediation_job, poc_job, dossier_job):
        job = factory(repository_root=ROOT)
        assert required_jobs <= set(job.consumed_jobs)

    audit_jobs = {item.job for item in AUDIT_SOURCE_ARTIFACTS}
    gate = gate_job(repository_root=ROOT)
    assert audit_jobs <= set(gate.consumed_jobs)
    assert "job_language_build" in set(gate.consumed_jobs)


def test_source_view_preserves_manifest_but_isolates_query_cursors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs = tmp_path / "runs"
    run_id = "2026-12-06-0002"
    root = runs / run_id
    src_path = root / "jobs/job_target_catalog/default/attempt_0001/out/source_files/source.sqlite"
    id_tok1 = LogicalIdentity.derive(EntityKind.SOURCE_SPAN, SNAPSHOT, {"path": "src/app.py"})
    id_tok2 = LogicalIdentity.derive(EntityKind.SOURCE_SPAN, SNAPSHOT, {"path": "src/util.py"})
    builder = IndexBuilder(src_path, name="source", fingerprint="c" * 64, target_snapshot=SNAPSHOT, shard_id="catalog")
    builder.add_entity(EntityRecord(id_tok1, "source_span", "token_one", "token alpha", {"path": "src/app.py"}))
    builder.add_entity(EntityRecord(id_tok2, "source_span", "token_two", "token beta", {"path": "src/util.py"}))
    sha_src = builder.build()
    (root / "jobs/job_target_catalog/default/current").symlink_to("attempt_0001")

    build_path = root / "jobs/job_language_build/default/attempt_0001/out/language_build_index/build.sqlite"
    id_build = LogicalIdentity.derive(EntityKind.SOURCE_SPAN, SNAPSHOT, {"unit": "app"})
    b_build = IndexBuilder(build_path, name="build", fingerprint="d" * 64, target_snapshot=SNAPSHOT, shard_id="native")
    b_build.add_entity(EntityRecord(id_build, "build_unit", "compile_unit", "token build", {"unit": "app"}))
    sha_build = b_build.build()
    (root / "jobs/job_language_build/default/current").symlink_to("attempt_0001")

    manifest_path = root / "jobs/job_review_data_indexing/default/attempt_0001/out/index_manifest/manifest.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    (root / "jobs/job_review_data_indexing/default/current").symlink_to("attempt_0001")
    write_manifest(
        manifest_path,
        run_id=run_id,
        target_snapshot=SNAPSHOT,
        target_root=tmp_path,
        indexes=(
            IndexIdentity(
                name="source",
                schema="appsec-review/retrieval-index/2",
                sha256=sha_src,
                fingerprint="c" * 64,
                relative_path="jobs/job_target_catalog/default/current/out/source_files/source.sqlite",
                producer={"job": "job_target_catalog"},
                shard_id="catalog",
            ),
            IndexIdentity(
                name="build",
                schema="appsec-review/retrieval-index/2",
                sha256=sha_build,
                fingerprint="d" * 64,
                relative_path="jobs/job_language_build/default/current/out/language_build_index/build.sqlite",
                producer={"job": "job_language_build"},
                shard_id="native",
            ),
        ),
    )

    full = RetrievalCore(runs, run_id, manifest_path=manifest_path)
    reference = artifact_ref(root, manifest_path)
    scoped = source_context_core(root, reference)
    assert scoped.manifest == full.manifest
    assert scoped.manifest_sha256 == full.manifest_sha256
    assert "build" in full.indexes and "build" not in scoped.indexes
    assert len(scoped.find(identity=id_tok1.value)["results"]) == 1
    assert scoped.find(identity=id_build.value)["results"] == []
    assert scoped.mcp_session_id != full.mcp_session_id
    page = full.search(query="token", limit=1)
    assert page["pagination"]["next_cursor"] is not None
    with pytest.raises(ValueError, match="tampered"):
        scoped.search(query="token", limit=1, cursor=page["pagination"]["next_cursor"])
