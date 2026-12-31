from __future__ import annotations

from dataclasses import asdict, replace
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config.cbmc import CbmcSettings
from appsec_review.container_runtime.executor import ExecutionResult
from appsec_review.jobs.cpp_index_scopes import IndexScope
from appsec_review.jobs.job_cbmc_analysis.analysis import Analysis, stage_source
from appsec_review.jobs.job_cbmc_analysis.protocol import (
    CompileRejected, OutputRejected, compile_argv, function_entries, goto_functions_output, judgment, native_json,
)
from appsec_review.storage import file_sha256, run_artifact

IMAGE = "sha256:" + "c" * 64


def settings(**overrides):
    return CbmcSettings(image_id=IMAGE, **{"enabled": True, **overrides})


def outcome(status="SUCCESS", *, name="f.pointer_dereference.1", trace=False):
    return [{"result": [{"property": name, "description": "pointer check", "status": status,
                         "sourceLocation": {"file": "/target/source/main.c", "line": "2"},
                         **({"trace": [{"stepType": "failure"}]} if trace else {})}]},
            {"cProverStatus": "success" if status == "SUCCESS" else "failure"}]


def functions(names=("f",)):
    return [{"functions": [
        {"name": name, "isBodyAvailable": True, "isInternal": False,
         "instructions": [{"sourceLocation": {"file": "/target/source/main.c", "line": str(line)}}
                          for line in (1, 3)]} for name in names]}]


def goto_functions_text(names=("f",), *, file="/target/source/main.c", lines=(1, 3)) -> bytes:
    sep = "^" * 44
    chunks = ["Reading GOTO program from '/inputs/unit.goto'"]
    for name in names:
        chunks.extend([sep, "", f"{name} /* {name} */"])
        for idx, line in enumerate(lines):
            chunks.append(f"        // {idx} file {file} line {line} function {name}")
            chunks.append("        SKIP")
        chunks.append(f"        // {len(lines)} file {file} line {lines[-1]} function {name}")
        chunks.append("        END_FUNCTION")
    return ("\n".join(chunks) + "\n").encode("utf-8")


SEED = {"path": "main.c", "start_line": 2, "end_line": 2, "rank": 0,
        "observation_ids": ["asr:tool_observation:" + "a" * 64]}


def fixture(tmp_path):
    run = tmp_path / "run"
    case = run / "data/cpp/projects/case"
    source = case / "source/main.c"
    source.parent.mkdir(parents=True)
    source.write_text("int f(int *p) {\n  return *p;\n}\n")
    accepted = {"target_path": "native/main.c", "scratch_path": "source/main.c",
                "sha256": file_sha256(source)}
    row = {"file": "/target/source/main.c", "arguments": ["clang", "-c", "/target/source/main.c", "-o", "old.o"]}
    database = case / "build/compile_commands.json"
    database.parent.mkdir()
    database.write_text(json.dumps([row]))
    scope = IndexScope("scope", "case", "native", "native", "f" * 64, case, (accepted,),
                       ({"target_path": "native/main.c", "arguments": row["arguments"]},),
                       run_artifact(run, database), {"main.c": accepted})
    job = SimpleNamespace(run_root=run, repository_root=tmp_path, attempt_root=run / "attempt",
                          config=SimpleNamespace(settings={}))
    return scope, row, SimpleNamespace(job=job)


class FakeExecutor:
    def __init__(self, run, responses=None, *, timed_out=False, wrong_image=False, discovery_response=None):
        self.run = run
        self.responses = list(responses or [(0, outcome())])
        self.timed_out = timed_out
        self.wrong_image = wrong_image
        self.discovery_response = discovery_response or (0, goto_functions_text())
        self.requests = []

    def execute(self, request):
        self.requests.append(request)
        assert request.argv[:3] == ("/usr/bin/timeout", "--signal=TERM", "--kill-after=2s")
        command = request.argv[4]
        if command == "/usr/bin/goto-cc":
            (request.scratch_root / "unit.goto").write_bytes(b"fixture goto")
            code, data = 0, []
        elif command == "/usr/bin/goto-instrument":
            code, data = self.discovery_response
        else:
            code, data = self.responses.pop(0)
        stdout, stderr, receipt = [request.scratch_root / name for name in ("stdout.bin", "stderr.bin", "execution.json")]
        stdout.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
        stderr.write_text("")
        receipt.write_text(json.dumps({"argv": list(request.argv), "exit_code": code}))
        rel = lambda path: path.relative_to(self.run).as_posix()
        return ExecutionResult("appsec-review/container-execution/1", "tool-cbmc", "fixture", "wrong" if self.wrong_image else IMAGE,
                               IMAGE, "argv", (), {}, "start", "end", code, self.timed_out, False, False, False,
                               rel(stdout), rel(stderr), rel(receipt))


def test_compile_admission_preserves_semantics_and_replaces_output():
    row = {"file": "/target/source/a.c", "arguments": [
        "clang", "-DVALUE=2", "-I", "/target/source/include", "-std=c11",
        "-c", "/target/source/a.c", "-o", "/tmp/native.o", "-MMD", "-MF", "/tmp/deps",
    ]}
    argv, replaced = compile_argv(row)
    assert argv == ("/usr/bin/goto-cc", "-c", "-DVALUE=2", "-I", "/target/source/include",
                    "-std=c11", "/target/source/a.c", "-o", "/scratch/unit.goto")
    assert "/tmp/native.o" in replaced


@pytest.mark.parametrize("flag", ["@response", "-fplugin=evil.so", "--sysroot=/outside", "-I/outside", "-Wp,-include,/outside"])
def test_compile_admission_rejects_unmodeled_flags(flag):
    with pytest.raises(CompileRejected):
        compile_argv({"file": "/target/source/a.c", "arguments": ["cc", flag, "/target/source/a.c"]})


def test_function_selection_requires_unique_source_backed_entry():
    entries, gaps = function_entries(functions(), [SEED], max_instructions=10)
    assert entries[0]["function"] == "f" and entries[0]["seeds"] == [SEED] and not gaps
    entries, gaps = function_entries(functions(("f", "g")), [SEED], max_instructions=10)
    assert entries == [] and gaps[0]["reason"] == "function_ambiguous"
    with pytest.raises(OutputRejected, match="instruction bound"):
        function_entries(functions(), [SEED], max_instructions=1)


def test_bounded_pass_counterexample_and_unwinding_are_distinct():
    assert judgment(outcome(), 0, max_properties=10)["judgment"] == "bounded_pass"
    failure = judgment(outcome("FAILURE", trace=True), 10, max_properties=10)
    assert failure["judgment"] == "counterexample_candidate" and failure["candidate_count"] == 1
    unwind = judgment(outcome("FAILURE", name="f.unwind.0", trace=True), 10, max_properties=10)
    assert unwind["judgment"] == "inconclusive" and unwind["retry_unwind"]
    missing = judgment(outcome("FAILURE", name="f.no-body.1", trace=True), 10, max_properties=10)
    assert missing["judgment"] == "inconclusive" and not missing["retry_unwind"]
    no_trace = judgment(outcome("FAILURE"), 10, max_properties=10)
    assert no_trace["judgment"] == "inconclusive"
    warning = judgment([{"messageType": "WARNING"}, *outcome()], 0, max_properties=10)
    assert warning["judgment"] == "inconclusive"


@pytest.mark.parametrize("data,code", [
    ([], 0), ([{"result": []}, {"cProverStatus": "success"}], 0),
    (outcome("FAILURE", trace=True), 0), (outcome(), 10),
    (outcome(), 6), ([*outcome(), {"cProverStatus": "success"}], 0),
])
def test_incomplete_or_contradictory_native_output_is_rejected(data, code):
    with pytest.raises(OutputRejected):
        judgment(data, code, max_properties=10)


def test_native_json_rejects_duplicate_fields_and_truncation():
    for data in (b'[{"result":[],"result":[]}]', b'[{"result":', b'{}', b'\xff'):
        with pytest.raises(OutputRejected):
            native_json(data, 1024)
    with pytest.raises(OutputRejected, match="bound"):
        native_json(b"[{}]", 2)
    malformed = outcome()
    malformed[0]["result"][0]["status"] = {}
    with pytest.raises(OutputRejected):
        judgment(malformed, 0, max_properties=10)


def test_staging_refuses_changed_source_and_unlisted_files_never_reach_mount(tmp_path):
    scope, _, unit = fixture(tmp_path)
    (scope.case_root / "source/extra.h").write_text("unaccepted")
    stage_source(scope, unit.job.attempt_root / "input", settings())
    assert not (unit.job.attempt_root / "input/source/extra.h").exists()
    (scope.case_root / "source/main.c").write_text("changed")
    with pytest.raises(ValueError, match="changed"):
        stage_source(scope, unit.job.attempt_root / "another", settings())


def test_staging_refuses_symlink_ancestors(tmp_path):
    scope, _, unit = fixture(tmp_path)
    source = scope.case_root / "source"
    relocated = scope.case_root / "original"
    source.rename(relocated)
    source.symlink_to(relocated, target_is_directory=True)
    with pytest.raises(ValueError, match="symlink"):
        stage_source(scope, unit.job.attempt_root / "input", settings())


def test_execution_uses_original_source_and_retries_only_unwinding(tmp_path):
    scope, row, unit = fixture(tmp_path)
    executor = FakeExecutor(unit.job.run_root, [
        (10, outcome("FAILURE", name="f.unwind.0", trace=True)),
        (10, outcome("FAILURE", trace=True)),
    ])
    engine = Analysis(unit, settings(), executor_factory=lambda *_: executor)
    results = engine.translation_unit(scope, row, [SEED], scope.case_root)
    assert results[0]["judgment"] == "counterexample_candidate"
    assert results[0]["unwind_limits_attempted"] == [8, 32]
    assert results[0]["seed_locations"][0]["file_sha256"] == scope.files[0]["sha256"]
    assert [r.argv[4] for r in executor.requests] == [
        "/usr/bin/goto-cc", "/usr/bin/goto-instrument", "/usr/bin/cbmc", "/usr/bin/cbmc"]
    assert all(r.target_root == scope.case_root for r in executor.requests)
    assert all("--unwinding-assertions" in r.argv for r in executor.requests[2:])
    assert all(r.accepted_exit_codes == frozenset({0, 10, 124}) for r in executor.requests[2:])
    assert all(int(r.argv[3]) == settings().command_timeout_seconds - 3 for r in executor.requests)
    assert all(r.extra_mounts[0].read_only and r.extra_mounts[0].target == "/inputs/unit.goto"
               for r in executor.requests[1:])


def test_exhausted_budget_launches_nothing_and_timeout_is_not_clean(tmp_path):
    scope, row, unit = fixture(tmp_path)
    executor = FakeExecutor(unit.job.run_root)
    engine = Analysis(unit, settings(), executor_factory=lambda *_: executor, clock=lambda: 0)
    engine.clock = lambda: 301
    results = engine.translation_unit(scope, row, [SEED], scope.case_root)
    assert results[0]["judgment"] == "not_attempted" and not executor.requests
    failed = Analysis(unit, settings(), executor_factory=lambda *_: FakeExecutor(unit.job.run_root, timed_out=True))
    result = failed.translation_unit(scope, row, [SEED], scope.case_root)
    assert result[0]["judgment"] == "inconclusive"


def test_image_identity_mismatch_fails_instead_of_publishing_a_gap(tmp_path):
    scope, row, unit = fixture(tmp_path)
    engine = Analysis(unit, settings(), executor_factory=lambda *_: FakeExecutor(unit.job.run_root, wrong_image=True))
    with pytest.raises(ValueError, match="admitted image"):
        engine.translation_unit(scope, row, [SEED], scope.case_root)


@pytest.mark.parametrize("change", [{"enabled": 1}, {"max_functions": True}, {"unwind_limits": [32, 8]},
                                   {"unknown": 3}, {"image_id": "moving-tag"}])
def test_settings_are_closed_and_typed(change):
    with pytest.raises(ValueError):
        CbmcSettings.from_mapping({"image_id": IMAGE, **change})


def test_function_budget_records_omitted_entry(tmp_path):
    scope, row, unit = fixture(tmp_path)
    executor = FakeExecutor(unit.job.run_root)
    engine = Analysis(unit, settings(max_functions=1), executor_factory=lambda *_: executor)
    engine.function_count = 1
    result = engine.translation_unit(scope, row, [SEED], scope.case_root)[0]
    assert result["judgment"] == "not_attempted" and result["gaps"] == ["function_budget"]
    assert len(executor.requests) == 2


def admitted_fixture(tmp_path, monkeypatch, *, wrong_seed_hash=False):
    from appsec_review.jobs.job_cbmc_analysis import job as module
    from appsec_review.retrieval import EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, SourceLocation, write_manifest
    scope, row, unit = fixture(tmp_path)
    job = unit.job
    job.source_fingerprint = "none"
    job.evidence_target_snapshot = "f" * 64
    job.run_id, job.attempt_id = "run", "attempt_0001"
    job.config.settings = asdict(settings())
    job.events = SimpleNamespace(write=lambda *args, **kwargs: None)
    unit.unit_root = job.attempt_root / "steps/acceptance/tasks/publish_handoff"
    unit.unit_root.mkdir(parents=True)
    unit.unit_id = "acceptance.publish_handoff"
    shard = job.run_root / "data/indices/observations/seeds.sqlite"
    builder = IndexBuilder(shard, name="observations", fingerprint="a" * 64,
                           target_snapshot="f" * 64, shard_id="seeds")
    location = SourceLocation("f" * 64, "native/main.c", "0" * 64 if wrong_seed_hash else scope.files[0]["sha256"],
                              0, 20, 2, 2, 1, 1, producer_location={}, mapping_method="fixture", confidence=1.0)
    builder.add_entity(EntityRecord(
        LogicalIdentity.parse(SEED["observation_ids"][0]), "seed", "pointer", "pointer finding",
        {"tool_id": "tool-cppcheck", "category": "source_sast", "native_rule_id": "nullPointer",
         "native_severity": "high"}, location))
    digest = builder.build()
    identity = IndexIdentity("observations", "appsec-review/retrieval-index/2", digest, "a" * 64,
                             shard.relative_to(job.run_root).as_posix(), {"job": "job_evidence_collection"}, (), "seeds")
    manifest = job.run_root / "data/indices/manifests/input.json"
    write_manifest(manifest, run_id="run", target_snapshot="f" * 64, target_root=scope.case_root,
                   indexes=[identity])
    job.input_manifest_path, job.input_manifest_sha256 = manifest, file_sha256(manifest)
    accepted = {"handoff": {"source_fingerprint": "f" * 64}}
    summary_path = job.run_root / "data/jobs/job_cpp_compiled_analysis/attempts/attempt_0001/steps/acceptance/tasks/publish_handoff/summary.json"
    summary_path.parent.mkdir(parents=True)
    summary_path.write_text(json.dumps({"schema": "appsec-review/cpp-compiled-analysis/2"}))
    summary_ref = run_artifact(job.run_root, summary_path)
    supplied = SimpleNamespace(handoff={
        "completion_status": "SUCCEEDED",
        "outputs": {"acceptance.publish_handoff": {"artifact": summary_ref}},
        "artifacts": [summary_ref]})
    shard_ref = run_artifact(job.run_root, shard)
    evidence = SimpleNamespace(handoff={
        "completion_status": "SUCCEEDED",
        "job_id": "job_evidence_collection",
        "artifacts": [shard_ref]})
    monkeypatch.setattr(module, "accepted_cpp_scopes", lambda _: (accepted, [scope], {}))
    monkeypatch.setattr(
        module, "_accepted_upstream_handoff",
        lambda _root, producer, **_kw: (
            supplied if producer == "job_cpp_compiled_analysis"
            else evidence if producer == "job_evidence_collection"
            else None
        ),
    )
    return module, scope, row, unit


def test_real_selection_analysis_and_index_publication_are_consumable(tmp_path):
    from appsec_review.indexing.store import ShardSet
    from appsec_review.retrieval import EntityKind
    from appsec_review.retrieval.index import load_verified_manifest
    from appsec_review.review.bounded_analysis import BoundedAnalysisContext
    from appsec_review.review.evidence import classify
    from appsec_review.review.models import Admissibility, Predicate
    from appsec_review.provenance import verify_native_reference
    harness = runtime_fixture(tmp_path, responses=[(10, outcome("FAILURE", trace=True))])
    run_units(harness)
    accepted = harness.runner.finalize_attempt(harness.job, harness.claim)
    outputs = accepted["result"]["outputs"]
    selected = json.loads((harness.root / outputs["load.accepted_inputs"]["artifact"]["path"]).read_bytes())
    assert len(selected["work"]) == 1
    analyzed = json.loads((harness.root / outputs["analyze.bounded_checks"]["artifact"]["path"]).read_bytes())
    assert analyzed["counts"] == {"counterexample_candidate": 1}
    published = outputs["acceptance.publish_handoff"]
    manifest, _ = load_verified_manifest(harness.root, harness.root / published["index_manifest"]["path"],
                                         published["index_manifest"]["sha256"])
    cbmc = [shard for shard in manifest["indexes"] if shard["producer"].get("job") == "job_cbmc_analysis"]
    store = ShardSet(harness.root, manifest["indexes"])
    records = list(store.entities(cbmc, kinds=("review_signal",)))
    assert len(records) == 1 and records[0]["payload"]["judgment"] == "counterexample_candidate"
    assert records[0]["payload"]["seed_observation_ids"] == SEED["observation_ids"]
    [native] = records[0]["payload"]["common"]["evidence_refs"]
    assert verify_native_reference(harness.root, native, resolve=True) == outcome("FAILURE", trace=True)
    assert all(classify(EntityKind.REVIEW_SIGNAL, p, tuple(Predicate)) is Admissibility.INDIRECT for p in Predicate)
    review_scope = SimpleNamespace(run_root=harness.root, store=store,
                                  select=lambda predicate: tuple(s for s in manifest["indexes"] if predicate(s)),
                                  shard_sha256=lambda shard: shard["sha256"])
    context = BoundedAnalysisContext(review_scope)
    entries, gaps = context.for_leads(
        [SimpleNamespace(path="native/main.c", observation_id=SEED["observation_ids"][0])])
    assert len(entries) == 1 and entries[0].role == "bounded_analysis" and not gaps
    assert entries[0].id == records[0]["identity"]
    unrelated, missing = context.for_leads(
        [SimpleNamespace(path="native/main.c", observation_id="asr:tool_observation:" + "d" * 64)])
    assert unrelated == [] and missing[0].state == "unavailable"
    assert published["terminal_status"] == "SUCCEEDED"
    assert any(row["status"] == "partial" for row in store.coverage(cbmc))


def test_native_result_publication_requires_active_shared_owner(tmp_path, monkeypatch):
    from appsec_review.storage import atomic_json
    from appsec_review.storage.shared import current

    module, _, _, unit = admitted_fixture(tmp_path, monkeypatch)
    assert current() is None
    selected = module.plan(unit.job, settings())
    analyzed = module.analyze(unit, selected, settings(),
                              lambda *_: FakeExecutor(unit.job.run_root, [(0, outcome())]))
    plan_path = unit.job.attempt_root / "plan.json"
    result_path = unit.job.attempt_root / "artifacts/cbmc/analysis.json"
    atomic_json(plan_path, selected)
    atomic_json(result_path, analyzed)
    with pytest.raises(ValueError, match="native provenance requires a run-owned publication attempt"):
        module.publish(unit, analyzed, run_artifact(unit.job.run_root, plan_path),
                       run_artifact(unit.job.run_root, result_path))
    assert not (unit.job.attempt_root / "out/cbmc_summary/summary.json").exists()
    assert not (unit.job.attempt_root / "out/cbmc_summary/index-manifest.json").exists()


def test_foreign_seed_bytes_and_changed_manifest_are_rejected(tmp_path, monkeypatch):
    module, _, _, unit = admitted_fixture(tmp_path, monkeypatch, wrong_seed_hash=True)
    with pytest.raises(ValueError, match="identities differ"):
        module.plan(unit.job, settings())
    unit.job.input_manifest_path.write_text("{}")
    with pytest.raises(ValueError, match="changed"):
        module.plan(unit.job, settings())


def test_foreign_target_snapshot_is_rejected(tmp_path, monkeypatch):
    module, _, _, unit = admitted_fixture(tmp_path, monkeypatch)
    unit.job.evidence_target_snapshot = "d" * 64
    with pytest.raises(ValueError, match="different target"):
        module.plan(unit.job, settings())


def test_missing_cpp_input_reports_gap_instead_of_clean_result(tmp_path, monkeypatch):
    module, scope, _, unit = admitted_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(module, "accepted_cpp_scopes",
                        lambda _: ({"handoff": {"source_fingerprint": "f" * 64}}, [], {"case": "build failed"}))
    selected = module.plan(unit.job, settings())
    assert selected["work"] == [] and selected["gaps"][0]["schema"] == "appsec-review/producer-gap/1"
    monkeypatch.setattr(module, "accepted_cpp_scopes",
                        lambda _: ({"handoff": {"source_fingerprint": "f" * 64}}, [], {}))
    unmapped = module.plan(unit.job, settings())
    assert unmapped["work"] == []
    assert any("no accepted compiled source scope" in gap["reason"] for gap in unmapped["gaps"])


def test_registry_topology_contracts_and_disabled_projection():
    from appsec_review.config import load_config
    from appsec_review.runtime.registry import builtin_registry
    from appsec_review.orchestration.topology import wave1_dependencies, upstream_closure
    from appsec_review.jobs.artifacts import Artifact
    from appsec_review.jobs.job_cbmc_analysis.job import CONSUMES, PRODUCES
    root = Path(__file__).resolve().parents[3]
    registry = builtin_registry()
    registry.require_matches(load_config(root / "appsec-review.toml").jobs, surface="CBMC unit")
    jobs = set(registry.job_ids())
    graph = wave1_dependencies(jobs)
    assert "job_cbmc_analysis" in upstream_closure("job_review_package_assembly", graph, jobs)
    assert "job_cbmc_analysis" in upstream_closure("job_inference_security_review", graph, jobs)
    disabled = wave1_dependencies(jobs - {"job_cbmc_analysis"})
    assert "job_cbmc_analysis" not in disabled
    job = registry.build("job_cbmc_analysis")
    assert job.strict_gaps and job.target_access.value == "accepted_evidence"
    assert job.produces == PRODUCES and job.consumes == CONSUMES
    assert all(isinstance(a, Artifact) and a.job == "job_cbmc_analysis" for a in PRODUCES)
    assert {a.name: a.disposition for a in PRODUCES} == {
        "cbmc_plan": "artifact_only", "cbmc_results": "indexed",
        "cbmc_coverage": "indexed", "cbmc_summary": "artifact_only", "cbmc_raw": "protected",
    }
    assert set(job.upstream_jobs) == {
        "job_target_catalog", "job_cpp_compiled_analysis", "job_evidence_collection",
        "job_codeql_analysis", "job_clang_static_analysis",
    }


def test_native_trace_preview_is_bounded_and_preserves_failure():
    data = outcome("FAILURE", trace=True)
    data[0]["result"][0]["trace"] = [
        {"stepType": "assignment", "lhs": f"x{i}", "value": {"data": "1" * 50}} for i in range(8)
    ] + [{"stepType": "failure"}]
    result = judgment(data, 10, max_properties=10, max_trace_steps=3, max_trace_value_chars=8)
    prop = result["properties"][0]
    assert len(prop["trace"]) == 3 and prop["trace_omitted"] == 6
    assert prop["trace"][0]["value"] == "1" * 8 and prop["trace"][-1]["kind"] == "failure"


def test_expected_command_deadline_is_inconclusive(tmp_path):
    scope, row, unit = fixture(tmp_path)
    executor = FakeExecutor(unit.job.run_root, [(124, [])])
    engine = Analysis(unit, settings(), executor_factory=lambda *_: executor)
    result = engine.translation_unit(scope, row, [SEED], scope.case_root)[0]
    assert result["judgment"] == "inconclusive" and "command deadline" in result["reason"]
    assert 124 in executor.requests[-1].accepted_exit_codes


def test_unresolving_native_failure_does_not_become_a_candidate(tmp_path):
    from appsec_review.review.bounded_analysis import summary
    scope, row, unit = fixture(tmp_path)
    data = outcome("FAILURE", trace=True)
    data[0]["result"][0]["sourceLocation"]["line"] = "9000"
    executor = FakeExecutor(unit.job.run_root, [(10, data)])
    result = Analysis(unit, settings(), executor_factory=lambda *_: executor).translation_unit(
        scope, row, [SEED], scope.case_root)[0]
    assert result["judgment"] == "inconclusive" and result["candidate_count"] == 0
    assert "failed_property_source_unresolved" in result["gaps"]
    assert summary({"schema": "appsec-review/cbmc-result/1", **result})["counterexamples"] == []


def test_model_view_exposes_conditional_judgment_and_assumptions(tmp_path):
    from appsec_review.retrieval.core import RetrievalCore
    from appsec_review.review.package_view import ViewLimits, build_view
    from appsec_review.review.packages import PackageSettings, assemble_packages
    from appsec_review.review.scope import accept_manifest
    from tests.fixtures.inference_review.builder import build_accepted_index_set
    fixture_run = build_accepted_index_set(tmp_path, publish_v1_packages=False)
    assembly = assemble_packages(accept_manifest(fixture_run.run_root), PackageSettings(lead_cluster_lines=0))
    package = next(p.document() for p in assembly.packages if fixture_run.ids["sast_critical"] in p.lead_ids)
    identity = "asr:review_signal:" + "b" * 64
    package["context"].append({"id": identity, "kind": "review_signal", "role": "bounded_analysis"})
    package["retrieval"]["entity_ids"].append(identity)
    core = RetrievalCore(fixture_run.runs_dir, fixture_run.run_id)
    payload = {
        "schema": "appsec-review/cbmc-result/1", "judgment": "bounded_pass", "function": "parse",
        "reason": "conditional", "property_count": 1, "candidate_count": 0,
        "unwind_limits_attempted": [8], "assumptions": ["caller preconditions not established"],
        "gaps": [], "properties": [], "omitted_properties": 0,
    }

    class RetrievalBoundary:
        def find(self, **kwargs):
            if kwargs.get("identity") == identity:
                return {"results": [{"identity": identity, "kind": "review_signal", "payload": payload}]}
            return core.find(**kwargs)

        def __getattr__(self, name):
            return getattr(core, name)

    view = build_view(package, RetrievalBoundary(), ViewLimits(48 * 1024, 160, 6))
    row = next(item for item in view.document["other_context"] if item.get("role") == "bounded_analysis")
    assert row["bounded_analysis"]["judgment"] == "bounded_pass"
    assert row["bounded_analysis"]["assumptions"] == ["caller preconditions not established"]
    assert identity in view.labels.values()


def test_real_executor_keeps_isolation_and_reuses_goto_read_only(tmp_path, monkeypatch):
    from appsec_review.container_runtime.executor import ContainerExecutor, CommandOutcome
    from appsec_review.jobs.job_cbmc_analysis import analysis as module
    scope, _, unit = fixture(tmp_path)
    unit.job.repository_root = Path(__file__).resolve().parents[3]
    binary = unit.job.run_root / "compiled.goto"
    binary.write_bytes(b"fixture goto")
    calls = []

    def docker_boundary(argv, timeout):
        if argv[:3] == ("docker", "image", "inspect"):
            return CommandOutcome(0, IMAGE.encode(), b"")
        assert list(argv[:2]) == ["docker", "run"]
        calls.append((list(argv), timeout))
        return CommandOutcome(0, b"[]", b"")

    class SignatureBoundary:
        def verify(self, image_id, *, reference):
            assert image_id == IMAGE

    monkeypatch.setattr(module, "ContainerExecutor", lambda catalog, root: ContainerExecutor(
        catalog, root, runner=docker_boundary, image_verifier=SignatureBoundary()))
    engine = Analysis(unit, settings())
    engine.execute(scope.case_root, ("/usr/bin/goto-instrument", "--show-goto-functions", "--json-ui",
                                    "/inputs/unit.goto"), goto=run_artifact(unit.job.run_root, binary))
    [(argv, timeout)] = calls
    assert argv[argv.index("--network") + 1] == "none" and "--read-only" in argv
    assert argv[argv.index("--cap-drop") + 1] == "ALL"
    assert argv[argv.index("--entrypoint") + 1] == "/usr/bin/timeout"
    assert timeout <= settings().command_timeout_seconds
    mounts = [argv[index + 1] for index, value in enumerate(argv) if value == "--mount"]
    assert any("dst=/inputs/unit.goto,readonly" in mount for mount in mounts)
    assert [mount for mount in mounts if not mount.endswith(",readonly")] == [
        mount for mount in mounts if "dst=/scratch" in mount]


def runtime_fixture(tmp_path, *, responses=None, planning_gap=False, no_work=False, discovery_response=None,
                    clang_findings=None, checker="cbmc", executor_factory=None):
    """Publish inert upstream evidence through the real runner; fake only the checker's container."""
    from importlib import import_module

    from appsec_review.config import load_config
    from appsec_review.jobs.artifacts import (
        CLANG_STATIC_OBSERVATIONS, CLANG_STATIC_SCOPE_COVERAGE, CLANG_STATIC_SUMMARY,
        CPP_CASE_MATERIAL, CPP_PLAN_AND_SUMMARY, STATIC_TOOL_OBSERVATIONS,
    )
    from appsec_review.runtime.contracts import TargetAccess
    from appsec_review.retrieval import (
        EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, SourceLocation, write_manifest,
    )
    from appsec_review.runtime import Job, JobRunner, Unit
    from appsec_review.storage import atomic_json
    from tests.capture_fakes import build_capture_toml
    from tests.host_pins_support import write_host_pins
    from tests.release_support import write_release

    scope, _, _ = fixture(tmp_path)
    job_id = f"job_{checker}_analysis"
    write_release(tmp_path, ("job_cpp_compiled_analysis", "job_evidence_collection", job_id,
                            "job_clang_static_analysis"))
    config_path = tmp_path / "appsec-review.toml"
    config_path.write_text(
        '[runtime]\nruns_dir = "runs"\ndata_dir = "data"\n'
        + build_capture_toml()
        + '\n[review_policy.releases]\nplatform = "fixture-1"\nvalidation = "fixture-1"\n'
        '[jobs.job_cpp_compiled_analysis]\nname = "fixture_cpp"\n'
        '[jobs.job_cpp_compiled_analysis.settings]\nlane = "cpp"\n'
        '[jobs.job_cpp_compiled_analysis.steps.prepare]\n'
        '[jobs.job_evidence_collection]\nname = "fixture_sast"\n'
        '[jobs.job_clang_static_analysis]\nname = "fixture_clang"\n'
        '[jobs.job_clang_static_analysis.steps.analyze]\n'
        '[jobs.job_clang_static_analysis.steps.acceptance]\n'
        f'[jobs.{job_id}]\nname = "{checker}_analysis"\n[jobs.{job_id}.settings]\nenabled = true\n'
        + (f'tag = "{settings().tag}"\n' if checker == "cbmc" else "")
        + f'[jobs.{job_id}.steps.load.tasks.accepted_inputs]\n'
        f'[jobs.{job_id}.steps.analyze.tasks.bounded_checks]\n'
        f'[jobs.{job_id}.steps.acceptance.tasks.publish_handoff]\n')
    pins = write_host_pins(tmp_path / "host-pins.toml", images={settings().tag: IMAGE})
    config = load_config(config_path, host_pins=pins)
    runner = JobRunner(config)

    def cpp_catalog(unit):
        root = unit.job.run_root
        case = unit.job.output_dir(CPP_CASE_MATERIAL) / "case"
        source = case / "source/main.c"
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes((scope.case_root / "source/main.c").read_bytes())
        commands = [{"target_path": "native/main.c", "directory": "/scratch/source",
                     "arguments": ["clang", "-c", "/scratch/source/main.c", "-o", "old.o"]}]
        database = case / "compile_commands.json"
        atomic_json(database, commands)
        catalog = {"terminal_status": "SUCCEEDED", "compile_commands": commands,
                   "compile_database": run_artifact(root, database),
                   "mapping": {"project_id": "native", "root": "native", "case_snapshot": "f" * 64,
                               "files": [dict(scope.files[0])]}}
        projects = {} if no_work else {"case": catalog}
        if planning_gap:
            projects["unavailable"] = {"terminal_status": "FAILED", "gaps": ["fixture build unavailable"]}
        return {"projects": projects, "artifacts": [run_artifact(root, source), run_artifact(root, database)]}

    def cpp_publish(unit):
        root = unit.job.run_root
        summary = unit.job.output_file(CPP_PLAN_AND_SUMMARY, "summary.json")
        atomic_json(summary, {"schema": "appsec-review/cpp-compiled-analysis/2"})
        manifest = unit.job.output_file(CPP_PLAN_AND_SUMMARY, "cpp.json")
        write_manifest(manifest, run_id=unit.job.run_id, target_snapshot="f" * 64,
                       target_root=scope.case_root, indexes=[])
        return {"artifact": run_artifact(root, summary), "index_manifest": run_artifact(root, manifest)}

    cpp = Job("job_cpp_compiled_analysis", "fixture_cpp", lambda _: {},
              units=(Unit("catalog.projects", cpp_catalog),
                     Unit("acceptance.publish_handoff", cpp_publish, ("catalog.projects",))),
              produces=(CPP_PLAN_AND_SUMMARY, CPP_CASE_MATERIAL),
              target_access=TargetAccess.CHECKOUT)
    accepted_cpp = runner.run(cpp, target_root=scope.case_root, source_fingerprint="f" * 64)
    run_id = accepted_cpp["status"]["run_id"]

    def sast_publish(unit):
        root = unit.job.run_root
        shard = unit.job.open_sqlite_output(STATIC_TOOL_OBSERVATIONS, "seeds.sqlite")
        builder = IndexBuilder(shard, name="observations", fingerprint="a" * 64,
                               target_snapshot="f" * 64, shard_id="seeds")
        if not no_work and clang_findings is None:
            location = SourceLocation("f" * 64, "native/main.c", scope.files[0]["sha256"],
                                      0, 20, 2, 2, 1, 1, producer_location={},
                                      mapping_method="fixture", confidence=1.0)
            builder.add_entity(EntityRecord(
                LogicalIdentity.parse(SEED["observation_ids"][0]), "seed", "pointer", "pointer finding",
                {"tool_id": "tool-cppcheck", "category": "source_sast", "native_rule_id": "nullPointer",
                 "native_severity": "high"}, location))
        digest = builder.build()
        index = IndexIdentity("observations", "appsec-review/retrieval-index/2", digest, "a" * 64,
                              shard.relative_to(root).as_posix(),
                              {"job": "job_evidence_collection"}, (), "seeds")
        manifest = unit.unit_root / "sast.json"
        write_manifest(manifest, run_id=run_id, target_snapshot="f" * 64,
                       target_root=scope.case_root, indexes=[index])
        return {"index_manifest": run_artifact(root, manifest)}

    sast = Job("job_evidence_collection", "fixture_sast", lambda _: {},
               units=(Unit("evidence_publication.publish", sast_publish),),
               produces=(STATIC_TOOL_OBSERVATIONS,))
    accepted_sast = runner.run(sast, run_id=run_id, target_root=scope.case_root, source_fingerprint="f" * 64)
    run_root = config.runtime.runs_dir / run_id
    executor = (executor_factory(run_root) if executor_factory is not None
                else FakeExecutor(run_root, responses, discovery_response=discovery_response))
    build_job = import_module(f"appsec_review.jobs.{job_id}.job").build_job
    job = build_job(executor_factory=lambda *_: executor)
    for stub_id in ("job_target_catalog", "job_codeql_analysis"):
        runner.run(Job(stub_id, "fixture", lambda _: {}, units=(Unit("noop", lambda _: {}),)),
                   run_id=run_id)
    upstream = {"job_cpp_compiled_analysis": accepted_cpp.get("handoff_sha256", ""),
                "job_evidence_collection": accepted_sast.get("handoff_sha256", "")}
    if clang_findings is None:
        runner.run(Job("job_clang_static_analysis", "fixture_clang", lambda _: {},
                       units=(Unit("noop", lambda _: {}),)), run_id=run_id)
    if clang_findings is not None:
        def clang_publish(unit):
            indexes = []
            for label in ("findings", "coverage"):
                shard_id = "clang-static-" + ("coverage-" if label == "coverage" else "") + "fixture"
                art = CLANG_STATIC_SCOPE_COVERAGE if label == "coverage" else CLANG_STATIC_OBSERVATIONS
                path = (unit.job.open_sqlite_output(art, shard_id + ".sqlite")
                        if art.kind == "sqlite"
                        else unit.job.output_file(art, shard_id + ".sqlite"))
                builder = IndexBuilder(path, name="observations", fingerprint="b" * 64,
                                       target_snapshot="f" * 64, shard_id=shard_id)
                if label == "findings" and clang_findings:
                    location = SourceLocation("f" * 64, "native/main.c", scope.files[0]["sha256"],
                                              0, 20, 2, 2, 1, 1, producer_location={},
                                              mapping_method="fixture", confidence=1.0)
                    builder.add_entity(EntityRecord(
                        LogicalIdentity.parse(SEED["observation_ids"][0]), "clang-seed", "pointer",
                        "Clang pointer finding", {"tool_id": "tool-clang-static-analysis",
                        "category": "source_sast", "native_rule_id": "core.NullDereference",
                        "native_severity": "high"}, location))
                if label == "coverage":
                    builder.add_coverage("clang", "complete", "fixture coverage")
                digest = builder.build()
                indexes.append(IndexIdentity("observations", "appsec-review/retrieval-index/2",
                                             digest, "b" * 64, path.relative_to(unit.job.run_root).as_posix(),
                                             {"job": "job_clang_static_analysis"}, (), shard_id))
            manifest = unit.job.output_file(CLANG_STATIC_SUMMARY, "clang.json")
            write_manifest(manifest, run_id=run_id, target_snapshot="f" * 64,
                           target_root=scope.case_root, indexes=indexes)
            return {"index_manifest": run_artifact(unit.job.run_root, manifest)}

        clang = Job("job_clang_static_analysis", "fixture_clang", lambda _: {},
                    units=(Unit("acceptance.publish_handoff", clang_publish),),
                    produces=(CLANG_STATIC_OBSERVATIONS, CLANG_STATIC_SCOPE_COVERAGE, CLANG_STATIC_SUMMARY))
        published_clang = runner.run(clang, run_id=run_id, target_root=scope.case_root,
                                     source_fingerprint="f" * 64)
        upstream["job_clang_static_analysis"] = published_clang.get("handoff_sha256", "")
    claim = runner.begin_attempt(job, run_id=run_id)
    return SimpleNamespace(runner=runner, job=job, claim=claim, executor=executor,
                           root=run_root, upstream=upstream, config=config)


def run_units(harness):
    for unit in harness.job.units:
        harness.runner.execute_or_reuse_unit(harness.job, harness.claim, unit.unit_id)


@pytest.mark.parametrize("findings", [True, False], ids=["findings-and-coverage", "empty-findings-and-coverage"])
def test_clang_seed_selection_excludes_coverage_under_real_contract(tmp_path, findings):
    harness = runtime_fixture(tmp_path, clang_findings=findings)
    run_units(harness)
    accepted = harness.runner.finalize_attempt(harness.job, harness.claim)
    assert accepted["status"]["terminal_status"] in {"SUCCEEDED", "NOT_APPLICABLE"}
    assert (harness.root / "jobs/job_cbmc_analysis/default/current").is_symlink()
    plan_ref = accepted["result"]["outputs"]["load.accepted_inputs"]["artifact"]
    selected = json.loads((harness.root / plan_ref["path"]).read_bytes())
    assert len(selected["work"]) == int(findings)
    if findings:
        assert selected["work"][0]["seeds"][0]["observation_ids"] == SEED["observation_ids"]
    input_manifest = json.loads((harness.root / harness.claim["input_manifest_path"]).read_bytes())
    clang_shards = [row for row in input_manifest["indexes"]
                    if row["producer"].get("job") == "job_clang_static_analysis"]
    # The manifest names the producer's whole index set; the plan above took its seeds from the findings alone.
    assert [row["shard_id"] for row in clang_shards] == ["clang-static-coverage-fixture", "clang-static-fixture"]
    assert any(a.name == "clang_static_observations" for a in harness.job.consumes)
    assert not any(a.name == "clang_static_scope_coverage" for a in harness.job.consumes)


@pytest.mark.parametrize("planning_gap,execution_gap", [(True, False), (False, True), (True, True)],
                         ids=["selection-only", "execution-only", "both"])
def test_runtime_accepts_canonical_planning_and_execution_gaps(tmp_path, planning_gap, execution_gap):
    harness = runtime_fixture(tmp_path, planning_gap=planning_gap, no_work=not execution_gap,
                              responses=[(124, [])])
    run_units(harness)
    accepted = harness.runner.finalize_attempt(harness.job, harness.claim)
    from appsec_review.runtime.artifacts import iter_instance_gaps
    assert accepted["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    outputs = accepted["result"]["outputs"]
    planning = outputs["load.accepted_inputs"]["gaps"]
    executed = outputs["analyze.bounded_checks"]["gaps"]
    published = outputs["acceptance.publish_handoff"]["gaps"]
    assert len(planning) == int(planning_gap)
    assert len(executed) == int(planning_gap) + int(execution_gap)
    assert all(gap in executed for gap in planning) and executed == published
    assert all(gap["unit_id"] is None for gap in published)
    recorded = list(iter_instance_gaps(Path(accepted["attempt_root"])))
    recorded_messages = {gap.reason for gap in recorded}
    assert {gap["reason"] for gap in published}.issubset(recorded_messages)
    assert accepted["status"]["gap_count"] == len(recorded) >= len(published)


@pytest.mark.parametrize("failure", ["timeout", "malformed"], ids=["timeout", "malformed"])
def test_failed_unwind_retry_preserves_round_provenance(tmp_path, failure):
    from appsec_review.indexing.store import ShardSet
    from appsec_review.provenance import verify_native_reference
    from appsec_review.retrieval.index import load_verified_manifest

    retry = (124, []) if failure == "timeout" else (0, b'[{"result":')
    harness = runtime_fixture(tmp_path, responses=[
        (10, outcome("FAILURE", name="f.unwind.0", trace=True)), retry])
    run_units(harness)
    analysis_path = harness.root / harness.claim["attempt_path"] / "out/cbmc_raw/analysis.json"
    analysis = json.loads(analysis_path.read_bytes())
    result = analysis["results"][0]
    assert result["unwind_limits_attempted"] == [8, 32]
    assert result["judgment"] == "inconclusive" and result["candidate_count"] == 0
    assert result["rounds"][0]["status"] == "validated"
    assert result["rounds"][1]["status"] == "failed"
    assert result["native_execution"] == result["executions"][-2]["receipt"]
    assert result["rounds"][0]["execution"] == result["native_execution"]
    assert result["rounds"][1]["execution"] == result["executions"][-1]["receipt"]
    assert result["rounds"][1]["output"] == result["executions"][-1]["stdout"]
    assert result["rounds"][1]["gaps"]
    assert "unwinding_incomplete" in result["gaps"]
    accepted = harness.runner.finalize_attempt(harness.job, harness.claim)
    output = accepted["result"]["outputs"]["acceptance.publish_handoff"]
    manifest, _ = load_verified_manifest(harness.root, harness.root / output["index_manifest"]["path"],
                                         output["index_manifest"]["sha256"])
    shards = [s for s in manifest["indexes"] if s["shard_id"].startswith("cbmc-results-")]
    store = ShardSet(harness.root, shards)
    [row] = store.entities(shards, kinds=("review_signal",))
    [native] = row["payload"]["common"]["evidence_refs"]
    assert native["execution_reference"] == result["native_execution"]
    assert verify_native_reference(harness.root, native, resolve=True) == outcome(
        "FAILURE", name="f.unwind.0", trace=True)


RAW_PATHS = (
    "00001/unit.goto", "00001/stdout.bin", "00001/stderr.bin", "00001/execution.json",
    "00002/stdout.bin", "00002/stderr.bin", "00002/execution.json",
    "00003/stdout.bin", "00003/stderr.bin", "00003/execution.json", "source",
)


@pytest.mark.parametrize("raw_path", RAW_PATHS, ids=[
    "goto", "compiler-stdout", "compiler-stderr", "compiler-receipt",
    "discovery-json", "discovery-stderr", "discovery-receipt",
    "native-json", "cbmc-stderr", "cbmc-receipt", "source-copy",
])
@pytest.mark.parametrize("damage", ["delete", "change"], ids=["delete", "change"])
@pytest.mark.parametrize("phase", ["acceptance", "reuse"], ids=["acceptance", "reuse"])
def test_runtime_rejects_damaged_raw_closure(tmp_path, raw_path, damage, phase):
    from appsec_review.runtime.resume import ResumePlanner

    harness = runtime_fixture(tmp_path)
    run_units(harness)
    accepted = None
    import os
    current_link = harness.root / "jobs/job_cbmc_analysis/default/current"
    if phase == "reuse":
        accepted = harness.runner.finalize_attempt(harness.job, harness.claim)
        reasons, _ = ResumePlanner(
            harness.config, harness.root, [harness.job], "none",
            dependencies={harness.job.job_id: tuple(harness.job.upstream_jobs)},
        ).accepted(harness.job)
        assert not reasons
    analysis_path = harness.root / harness.claim["attempt_path"] / "out/cbmc_raw/analysis.json"
    analysis_bytes = analysis_path.read_bytes()
    analysis = json.loads(analysis_bytes)
    raw = (harness.root / analysis["source_artifacts"][0]["path"] if raw_path == "source" else
           analysis_path.parent / "executions" / raw_path)
    if phase == "reuse":
        assert not os.access(raw, os.W_OK) and not os.access(raw.parent, os.W_OK)
    original = raw.read_bytes()
    changed = bytes(byte ^ 1 for byte in original) if original else b"changed"
    if damage == "delete":
        raw.parent.chmod(0o755)
        raw.unlink()
    else:
        raw.chmod(0o644)
        raw.write_bytes(changed)
    if phase == "acceptance":
        with pytest.raises(ValueError):
            harness.runner.finalize_attempt(harness.job, harness.claim)
        assert not current_link.exists()
    else:
        status_path = Path(accepted["attempt_root"]) / "status.json"
        before = status_path.read_bytes()
        context = harness.runner._context(harness.job, harness.claim)
        with pytest.raises(ValueError):
            for validator in harness.job.output_validators:
                validator(context, accepted["result"])
        assert status_path.read_bytes() == before
        assert current_link.is_symlink()
    assert analysis_path.read_bytes() == analysis_bytes
    assert raw.read_bytes() == changed if damage == "change" else not raw.exists()
    assert len(harness.executor.requests) == 3


@pytest.mark.parametrize("completed_calls", [2, 3], ids=["before-first-bound", "before-retry"])
def test_unlaunched_bound_is_distinct_from_failed_round(tmp_path, completed_calls):
    scope, row, unit = fixture(tmp_path)
    executor = FakeExecutor(unit.job.run_root, [(10, outcome("FAILURE", name="f.unwind.0", trace=True))])
    engine = Analysis(unit, settings(), executor_factory=lambda *_: executor,
                      clock=lambda: 301 if len(executor.requests) >= completed_calls else 0)
    [result] = engine.translation_unit(scope, row, [SEED], scope.case_root)
    assert len(executor.requests) == completed_calls
    assert result["judgment"] == "inconclusive" and result["candidate_count"] == 0
    unlaunched = result["rounds"][-1]
    assert unlaunched["status"] == "not_attempted" and unlaunched["gaps"] == ["BudgetExhausted"]
    assert "execution" not in unlaunched and "output" not in unlaunched
    if completed_calls == 3:
        assert result["unwind_limits_attempted"] == [8] and unlaunched["unwind"] == 32
        assert result["native_execution"] == result["rounds"][0]["execution"]
        assert result["native_output"] == result["rounds"][0]["output"]
        assert result["gaps"] == ["unwinding_incomplete", "BudgetExhausted"]
    else:
        assert result["unwind_limits_attempted"] == [] and unlaunched["unwind"] == 8
        assert result["property_count"] == 0
        assert "native_output" not in result and "native_execution" not in result


def test_discovery_failure_retains_goto_and_execution_artifacts(tmp_path):
    from appsec_review.runtime.resume import ResumePlanner

    harness = runtime_fixture(tmp_path, discovery_response=(124, []))
    run_units(harness)
    accepted = harness.runner.finalize_attempt(harness.job, harness.claim)
    assert accepted["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    analysis_ref = accepted["result"]["outputs"]["analyze.bounded_checks"]["artifact"]
    analysis = json.loads((harness.root / analysis_ref["path"]).read_bytes())
    assert len(analysis["executions"]) == 2 and analysis["results"][0]["property_count"] == 0
    artifacts = {ref["path"]: ref for ref in accepted["result"]["outputs"]["acceptance.publish_handoff"]["artifacts"]}
    goto = analysis["executions"][0]["goto"]
    assert artifacts[goto["path"]] == goto
    for execution in analysis["executions"]:
        for kind in ("stdout", "stderr", "receipt"):
            assert artifacts[execution[kind]["path"]] == execution[kind]
    goto_path = harness.root / goto["path"]
    goto_path.parent.chmod(0o755)
    goto_path.unlink()
    context = harness.runner._context(harness.job, harness.claim)
    with pytest.raises(ValueError):
        for validator in harness.job.output_validators:
            validator(context, accepted["result"])
    assert len(harness.executor.requests) == 2


@pytest.mark.parametrize("source,args", [
    ("/target/source/session.cpp", ["clang++", "-std=gnu++17", "-c", "/target/source/session.cpp"]),
    ("/target/source/request.cpp", ["clang++", "-std=c++17", "-c", "/target/source/request.cpp"]),
    ("/target/source/synthetic.cc", ["clang++", "-std=c++11", "-c", "/target/source/synthetic.cc"]),
    ("/target/source/modern.cxx", ["clang++", "-std=c++20", "-c", "/target/source/modern.cxx"]),
    ("/target/source/unflagged.cpp", ["clang++", "-c", "/target/source/unflagged.cpp"]),
    ("/target/source/c_flag.cpp", ["clang++", "-std=c11", "-c", "/target/source/c_flag.cpp"]),
    ("/target/source/cpp_flag.c", ["clang", "-std=c++98", "-c", "/target/source/cpp_flag.c"]),
])
def test_compile_admission_rejects_modern_or_unflagged_cpp_standards(source, args):
    with pytest.raises(CompileRejected):
        compile_argv({"file": source, "arguments": args})


@pytest.mark.parametrize("flag", ["-std=c++98", "-std=c++03", "-std=gnu++98", "-std=gnu++03"])
def test_compile_admission_allows_explicit_legacy_cpp98(flag):
    argv, _ = compile_argv({"file": "/target/source/legacy.cpp",
                            "arguments": ["clang++", flag, "-c", "/target/source/legacy.cpp", "-o", "legacy.o"]})
    assert argv == ("/usr/bin/goto-cc", "-c", flag, "/target/source/legacy.cpp", "-o", "/scratch/unit.goto")


def test_compact_goto_functions_parses_large_multi_function_table_without_json_truncation(tmp_path):
    sep = "^" * 44
    blocks = [
        "Reading GOTO program from '/inputs/unit.goto'",
        sep, "", "__CPROVER__start /* __CPROVER__start */",
        "        // 0 no location",
        "        // Labels: __CPROVER_HIDE",
        "        CALL __CPROVER_initialize()",
        "        END_FUNCTION",
    ]
    for fn_idx in range(120):
        fn_name = f"helper_{fn_idx:03d}"
        start_line = 10 + fn_idx * 10
        blocks.extend([sep, "", f"{fn_name} /* {fn_name} */"])
        blocks.append("        // 0 file /usr/include/stdlib.h line 42")
        blocks.append("        SKIP")
        for step in range(1, 200):
            line_no = start_line + (step % 8)
            blocks.append(f"        // {step} file /target/source/main.c line {line_no} column 5 function {fn_name}")
            blocks.append("        // Labels: L_BODY")
            blocks.append(f"        x = {step};")
        blocks.append(f"        // 200 file /target/source/main.c line {start_line + 8} function {fn_name}")
        blocks.append("        END_FUNCTION")
    compact_bytes = ("\n".join(blocks) + "\n").encode("utf-8")
    assert len(compact_bytes) < settings().max_output_bytes

    scope, row, unit = fixture(tmp_path)
    (scope.case_root / "source/main.c").write_text("\n".join(f"int line_{i};" for i in range(1, 1300)) + "\n")
    accepted = {"target_path": "native/main.c", "scratch_path": "source/main.c",
                "sha256": file_sha256(scope.case_root / "source/main.c")}
    scope = replace(scope, files=(accepted,))
    target = tmp_path / "staged"
    stage_source(scope, target, settings())
    seed = {"path": "main.c", "start_line": 514, "end_line": 514, "rank": 0,
            "observation_ids": SEED["observation_ids"]}
    executor = FakeExecutor(
        unit.job.run_root,
        [(0, [{"result": [{"property": "helper_050.bounds.1", "description": "array bounds",
                           "status": "SUCCESS", "sourceLocation": {"file": "/target/source/main.c", "line": "514"}}]},
              {"cProverStatus": "success"}])],
        discovery_response=(0, compact_bytes),
    )
    engine = Analysis(unit, settings(unwind_limits=(8,)), executor_factory=lambda *_: executor)
    results = engine.translation_unit(scope, row, [seed], target)
    assert len(results) == 1
    assert results[0]["function"] == "helper_050"
    assert results[0]["judgment"] == "bounded_pass"
    assert executor.requests[1].argv[4:] == (
        "/usr/bin/goto-instrument", "--show-goto-functions", "/inputs/unit.goto"
    )
    assert "--json-ui" not in executor.requests[1].argv
    assert "--drop-unused-functions" in executor.requests[2].argv
    assert "--object-bits" in executor.requests[2].argv

    with pytest.raises(OutputRejected, match="missing program header"):
        goto_functions_output(b"not goto-instrument output\n", 4096, max_instructions=100)
    with pytest.raises(OutputRejected, match="incomplete GOTO function body"):
        goto_functions_output(
            f"Reading GOTO program from '/inputs/unit.goto'\n{sep}\n\nf /* f */\n        // 0 no location\n".encode(),
            4096, max_instructions=100,
        )
    with pytest.raises(OutputRejected, match="instruction bound"):
        goto_functions_output(compact_bytes, settings().max_output_bytes, max_instructions=100)


def test_compact_goto_functions_accepts_labeled_end_function_epilogues(tmp_path):
    sep = "^" * 44
    compact = "\n".join([
        "Reading GOTO program from '/inputs/unit.goto'",
        sep, "", "frame_fill /* frame_fill */",
        "        // 0 file /target/source/main.c line 10 function frame_fill",
        "     1: IF !(n == 0) THEN GOTO 2",
        "        // 1 file /target/source/main.c line 11 function frame_fill",
        "        GOTO 2",
        "        // 2 file /target/source/main.c line 14 function frame_fill",
        "     2: END_FUNCTION",
        sep, "", "multi_digit /* multi_digit */",
        "        // 0 file /target/source/main.c line 20 function multi_digit",
        "    89: END_FUNCTION",
        sep, "", "six_digit /* six_digit */",
        "        // 0 file /target/source/main.c line 30 function six_digit",
        "100000: END_FUNCTION",
        sep, "", "multi_label /* multi_label */",
        "        // 0 file /target/source/main.c line 40 function multi_label",
        "     1: 2: END_FUNCTION",
        "",
    ]).encode("utf-8")
    parsed = goto_functions_output(compact, 4096, max_instructions=100)
    by_name = {fn["name"]: fn for fn in parsed[0]["functions"]}
    assert list(by_name) == ["frame_fill", "multi_digit", "six_digit", "multi_label"]
    assert by_name["frame_fill"]["sourceSpans"] == {"main.c": [10, 14]}
    assert by_name["frame_fill"]["instructionCount"] == 3

    with pytest.raises(OutputRejected, match="incomplete GOTO function body"):
        goto_functions_output(
            f"Reading GOTO program from '/inputs/unit.goto'\n{sep}\n\nf /* f */\nEND_FUNCTION\n".encode("utf-8"),
            4096,
            max_instructions=100,
        )
    with pytest.raises(OutputRejected, match="incomplete GOTO function body"):
        goto_functions_output(
            f"Reading GOTO program from '/inputs/unit.goto'\n{sep}\n\nf /* f */\n     label: END_FUNCTION\n".encode("utf-8"),
            4096,
            max_instructions=100,
        )

    scope, row, unit = fixture(tmp_path)
    (scope.case_root / "source/main.c").write_text("\n".join(f"int line_{i};" for i in range(1, 50)) + "\n")
    accepted = {"target_path": "native/main.c", "scratch_path": "source/main.c",
                "sha256": file_sha256(scope.case_root / "source/main.c")}
    scope = replace(scope, files=(accepted,))
    target = tmp_path / "staged"
    stage_source(scope, target, settings())
    seed = {"path": "main.c", "start_line": 11, "end_line": 11, "rank": 0,
            "observation_ids": SEED["observation_ids"]}
    executor = FakeExecutor(
        unit.job.run_root,
        [(0, [{"result": [{"property": "frame_fill.pointer_dereference.1", "description": "dereference failure",
                           "status": "SUCCESS", "sourceLocation": {"file": "/target/source/main.c", "line": "11"}}]},
              {"cProverStatus": "success"}])],
        discovery_response=(0, compact),
    )
    engine = Analysis(unit, settings(unwind_limits=(8,)), executor_factory=lambda *_: executor)
    results = engine.translation_unit(scope, row, [seed], target)
    assert len(results) == 1
    assert results[0]["function"] == "frame_fill"
    assert results[0]["judgment"] == "bounded_pass"


def test_plan_rejects_cpp17_units_without_starving_c_units_or_seeds(tmp_path):
    from appsec_review.config import load_config
    from appsec_review.indexing.store import ShardSet
    from appsec_review.jobs.job_cbmc_analysis.job import build_job
    from appsec_review.jobs.artifacts import (
        CPP_CASE_MATERIAL, CPP_PLAN_AND_SUMMARY, STATIC_TOOL_OBSERVATIONS,
    )
    from appsec_review.runtime.contracts import TargetAccess
    from appsec_review.retrieval import (
        EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, SourceLocation, write_manifest,
    )
    from appsec_review.runtime import Job, JobRunner, Unit
    from appsec_review.storage import atomic_json
    from tests.capture_fakes import build_capture_toml
    from tests.host_pins_support import write_host_pins
    from tests.release_support import write_release

    write_release(tmp_path, ("job_cpp_compiled_analysis", "job_evidence_collection", "job_cbmc_analysis"))
    config_path = tmp_path / "appsec-review.toml"
    config_path.write_text(
        '[runtime]\nruns_dir = "runs"\ndata_dir = "data"\n'
        + build_capture_toml()
        + '\n[review_policy.releases]\nplatform = "fixture-1"\nvalidation = "fixture-1"\n'
        '[jobs.job_cpp_compiled_analysis]\nname = "fixture_cpp"\n'
        '[jobs.job_cpp_compiled_analysis.settings]\nlane = "cpp"\n'
        '[jobs.job_cpp_compiled_analysis.steps.prepare]\n'
        '[jobs.job_evidence_collection]\nname = "fixture_sast"\n'
        '[jobs.job_cbmc_analysis]\nname = "cbmc_analysis"\n'
        f'[jobs.job_cbmc_analysis.settings]\nenabled = true\ntag = "{settings().tag}"\n'
        'max_translation_units = 5\nmax_seeds_per_scope = 6\nunwind_limits = [4]\n'
        '[jobs.job_cbmc_analysis.steps.load.tasks.accepted_inputs]\n'
        '[jobs.job_cbmc_analysis.steps.analyze.tasks.bounded_checks]\n'
        '[jobs.job_cbmc_analysis.steps.acceptance.tasks.publish_handoff]\n'
    )
    pins = write_host_pins(tmp_path / "host-pins.toml", images={settings().tag: IMAGE})
    config = load_config(config_path, host_pins=pins)
    runner = JobRunner(config)

    cpp_rels = ["src/session.cpp", "src/request.cpp", "src/main.cpp", "src/synthetic.cpp"]
    c_rels = ["src/util.c", "third_party/bzlib.c", "third_party/compress.c",
              "third_party/cJSON.c", "third_party/lz4frame.c"]
    hdr_rel = "src/cpp_only.hpp"
    file_hashes: dict[str, str] = {}
    target_dir = tmp_path / "target"
    target_dir.mkdir()

    def cpp_catalog(unit):
        root = unit.job.run_root
        case = unit.job.output_dir(CPP_CASE_MATERIAL) / "case"
        files = []
        commands = []
        artifacts = []
        hdr = case / "source" / hdr_rel
        hdr.parent.mkdir(parents=True, exist_ok=True)
        hdr.write_text("inline int only_cpp(int x) { return x + 1; }\n")
        file_hashes[hdr_rel] = file_sha256(hdr)
        files.append({"target_path": f"native/{hdr_rel}", "scratch_path": f"source/{hdr_rel}",
                      "sha256": file_hashes[hdr_rel]})
        artifacts.append(run_artifact(root, hdr))

        for rel in cpp_rels:
            src = case / "source" / rel
            src.parent.mkdir(parents=True, exist_ok=True)
            src.write_text('#include "cpp_only.hpp"\nint bad_cpp(int *p) {\n  return *p;\n}\n')
            file_hashes[rel] = file_sha256(src)
            files.append({"target_path": f"native/{rel}", "scratch_path": f"source/{rel}",
                          "sha256": file_hashes[rel]})
            artifacts.append(run_artifact(root, src))
            commands.append({
                "target_path": f"native/{rel}",
                "directory": "/scratch/source",
                "arguments": ["clang++", "-std=gnu++17", "-I/scratch/source/src", "-c",
                              f"/scratch/source/{rel}", "-o", f"{rel}.o"],
            })
        for rel in c_rels:
            src = case / "source" / rel
            src.parent.mkdir(parents=True, exist_ok=True)
            src.write_text("int ok_c(int *p) {\n  return *p;\n}\n")
            file_hashes[rel] = file_sha256(src)
            files.append({"target_path": f"native/{rel}", "scratch_path": f"source/{rel}",
                          "sha256": file_hashes[rel]})
            artifacts.append(run_artifact(root, src))
            commands.append({
                "target_path": f"native/{rel}",
                "directory": "/scratch/source",
                "arguments": ["clang", "-std=gnu11", "-c", f"/scratch/source/{rel}", "-o", f"{rel}.o"],
            })
        database = case / "compile_commands.json"
        atomic_json(database, commands)
        artifacts.append(run_artifact(root, database))
        catalog = {"terminal_status": "SUCCEEDED", "compile_commands": commands,
                   "compile_database": run_artifact(root, database),
                   "mapping": {"project_id": "native", "root": "native", "case_snapshot": "f" * 64, "files": files}}
        return {"projects": {"case": catalog}, "artifacts": artifacts}

    def cpp_publish(unit):
        root = unit.job.run_root
        summary = unit.job.output_file(CPP_PLAN_AND_SUMMARY, "summary.json")
        atomic_json(summary, {"schema": "appsec-review/cpp-compiled-analysis/2"})
        manifest = unit.job.output_file(CPP_PLAN_AND_SUMMARY, "cpp.json")
        write_manifest(manifest, run_id=unit.job.run_id, target_snapshot="f" * 64,
                       target_root=target_dir, indexes=[])
        return {"artifact": run_artifact(root, summary), "index_manifest": run_artifact(root, manifest)}

    cpp = Job("job_cpp_compiled_analysis", "fixture_cpp", lambda _: {},
              units=(Unit("catalog.projects", cpp_catalog),
                     Unit("acceptance.publish_handoff", cpp_publish, ("catalog.projects",))),
              produces=(CPP_PLAN_AND_SUMMARY, CPP_CASE_MATERIAL),
              target_access=TargetAccess.CHECKOUT)
    accepted_cpp = runner.run(cpp, target_root=target_dir, source_fingerprint="f" * 64)
    run_id = accepted_cpp["status"]["run_id"]

    def sast_publish(unit):
        root = unit.job.run_root
        shard = unit.job.open_sqlite_output(STATIC_TOOL_OBSERVATIONS, "seeds.sqlite")
        builder = IndexBuilder(shard, name="observations", fingerprint="a" * 64,
                               target_snapshot="f" * 64, shard_id="seeds")
        seeded = (
            [(rel, "critical", 2) for rel in cpp_rels]
            + [(hdr_rel, "high", 1)]
            + [(rel, "medium", 2) for rel in c_rels]
        )
        for idx, (rel, sev, line) in enumerate(seeded):
            obs_id = f"asr:tool_observation:{idx:064x}"
            loc = SourceLocation("f" * 64, f"native/{rel}", file_hashes[rel],
                                 0, 10, line, line, 1, 1, producer_location={},
                                 mapping_method="fixture", confidence=1.0)
            builder.add_entity(EntityRecord(
                LogicalIdentity.parse(obs_id), f"seed-{idx}", "ptr", "finding",
                {"tool_id": "tool-cppcheck", "category": "source_sast",
                 "native_rule_id": "nullPointer", "native_severity": sev}, loc))
        digest = builder.build()
        index = IndexIdentity("observations", "appsec-review/retrieval-index/2", digest, "a" * 64,
                              shard.relative_to(root).as_posix(), {"job": "job_evidence_collection"}, (), "seeds")
        manifest = unit.unit_root / "sast.json"
        write_manifest(manifest, run_id=run_id, target_snapshot="f" * 64,
                       target_root=target_dir, indexes=[index])
        return {"index_manifest": run_artifact(root, manifest)}

    sast = Job("job_evidence_collection", "fixture_sast", lambda _: {},
               units=(Unit("evidence_publication.publish", sast_publish),),
               produces=(STATIC_TOOL_OBSERVATIONS,))
    accepted_sast = runner.run(sast, run_id=run_id, target_root=target_dir, source_fingerprint="f" * 64)
    run_root = config.runtime.runs_dir / run_id

    class MultiCExecutor(FakeExecutor):
        def execute(self, request):
            self.requests.append(request)
            command = request.argv[4]
            if command == "/usr/bin/goto-cc":
                source_arg = request.argv[-3]
                assert source_arg.endswith(".c"), f"unexpected non-C compile: {source_arg}"
                self._last_source = source_arg
                (request.scratch_root / "unit.goto").write_bytes(b"fixture goto")
                code, data = 0, b""
            elif command == "/usr/bin/goto-instrument":
                code, data = 0, goto_functions_text(("ok_c",), file=self._last_source, lines=(1, 3))
            else:
                code, data = 0, [
                    {"result": [{"property": "ok_c.pointer_dereference.1", "description": "pointer check",
                                 "status": "SUCCESS",
                                 "sourceLocation": {"file": self._last_source, "line": "2"}}]},
                    {"cProverStatus": "success"},
                ]
            stdout, stderr, receipt = [request.scratch_root / n for n in ("stdout.bin", "stderr.bin", "execution.json")]
            stdout.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
            stderr.write_text("")
            receipt.write_text(json.dumps({"argv": list(request.argv), "exit_code": code}))
            rel = lambda p: p.relative_to(self.run).as_posix()
            return ExecutionResult("appsec-review/container-execution/1", "tool-cbmc", "fixture", IMAGE,
                                   IMAGE, "argv", (), {}, "start", "end", code, False, False, False, False,
                                   rel(stdout), rel(stderr), rel(receipt))

    executor = MultiCExecutor(run_root)
    job = build_job(executor_factory=lambda *_: executor)
    for stub_id in ("job_target_catalog", "job_codeql_analysis", "job_clang_static_analysis"):
        runner.run(Job(stub_id, "fixture", lambda _: {}, units=(Unit("noop", lambda _: {}),)),
                   run_id=run_id)
    claim = runner.begin_attempt(job, run_id=run_id)
    for unit_def in job.units:
        runner.execute_or_reuse_unit(job, claim, unit_def.unit_id)
    accepted = runner.finalize_attempt(job, claim)

    assert accepted["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    summary_ref = accepted["result"]["outputs"]["acceptance.publish_handoff"]["artifact"]
    summary = json.loads((run_root / summary_ref["path"]).read_bytes())
    plan_doc = json.loads((run_root / summary["plan"]["path"]).read_bytes())

    selected_files = [item["row"]["file"] for item in plan_doc["work"]]
    assert sorted(selected_files) == sorted(f"/target/source/{rel}" for rel in c_rels)
    assert plan_doc["omitted"]["translation_units"] == 0
    assert summary["counts"] == {"bounded_pass": 5}

    reasons = [gap["reason"] for gap in summary["gaps"]]
    for rel in cpp_rels:
        assert any(f"CompileRejected ({rel}):" in reason for reason in reasons), reasons
    assert not any("seed_without_translation_unit" in reason for reason in reasons), reasons

    manifest = json.loads((run_root / accepted["result"]["outputs"]["acceptance.publish_handoff"]["index_manifest"]["path"]).read_bytes())
    cov_shards = [s for s in manifest["indexes"] if str(s.get("shard_id", "")).startswith("cbmc-coverage-")]
    cov_rows = list(ShardSet(run_root, cov_shards).coverage(cov_shards))
    assert any("CompileRejected (src/session.cpp)" in (row["gap"] or "") for row in cov_rows)


def test_e6_4a_compile_argv_and_partition_scope_admit_build_sysroot_and_idirafter(tmp_path):
    from appsec_review.jobs.job_cbmc_analysis.job import _partition_scope

    scope, _, _ = fixture(tmp_path)
    (scope.case_root / "build/libfc_ai.a.p").mkdir(parents=True, exist_ok=True)
    (scope.case_root / "build/fc_config.h").write_text("#define FC_CONFIG_H 1\n")
    (scope.case_root / "sysroot/usr/include/x86_64-linux-gnu").mkdir(parents=True, exist_ok=True)
    (scope.case_root / "sysroot/usr/include/zlib.h").write_text("int zlibVersion(void);\n")

    meson_cmd = {
        "target_path": "native/main.c",
        "directory": "/scratch/build",
        "arguments": [
            "cc",
            "-I/scratch/build",
            "-I/scratch/build/libfc_ai.a.p",
            "-I/scratch/sysroot/usr/include",
            "-idirafter/scratch/sysroot/usr/include/x86_64-linux-gnu",
            "-idirafter", "/scratch/sysroot/usr/include",
            "-isystem/scratch/sysroot/usr/include",
            "-iquote/scratch/build",
            "-c", "../source/main.c",
            "-o", "libfc_ai.a.p/main.c.o",
        ],
    }
    meson_scope = replace(scope, compile_commands=(meson_cmd,))
    partition = _partition_scope(meson_scope)
    assert len(partition.admissible_container_rows) == 1
    assert not partition.rejected_rows
    container_row = partition.admissible_container_rows[0]
    assert container_row["directory"] == "/target/build"
    argv, _ = compile_argv(container_row)
    assert "-I/target/build" in argv
    assert "-I/target/build/libfc_ai.a.p" in argv
    assert "-I/target/sysroot/usr/include" in argv
    pairs = list(zip(argv, argv[1:]))
    assert ("-idirafter", "/target/sysroot/usr/include/x86_64-linux-gnu") in pairs
    assert ("-idirafter", "/target/sysroot/usr/include") in pairs
    assert ("-isystem", "/target/sysroot/usr/include") in pairs
    assert ("-iquote", "/target/build") in pairs

    for bad in ("-I/target/build/../etc", "-idirafter/etc", "-idirafter"):
        with pytest.raises(CompileRejected):
            compile_argv({"file": "/target/source/main.c", "arguments": ["cc", bad, "/target/source/main.c"]})


def test_e6_4b_compile_argv_and_execution_admit_codegen_flags_and_build_directory(tmp_path):
    from appsec_review.jobs.job_cbmc_analysis.protocol import compile_working_directory

    scope, _, unit = fixture(tmp_path)
    (scope.case_root / "build").mkdir(parents=True, exist_ok=True)
    row = {
        "file": "/target/source/main.c",
        "directory": "/target/build",
        "arguments": [
            "cc",
            "-I.",
            "-I../source",
            "-fdiagnostics-color=always",
            "-D_FILE_OFFSET_BITS=64",
            "-Wall",
            "-Winvalid-pch",
            "-std=gnu11",
            "-O2",
            "-g",
            "-fPIC",
            "-fPIE",
            "-pthread",
            "-mfpmath=sse",
            "-msse",
            "-msse2",
            "-fstack-protector-strong",
            "-fvisibility=hidden",
            "-pipe",
            "-MD",
            "-MQ", "main.c.o",
            "-MF", "main.c.o.d",
            "-o", "main.c.o",
            "-c", "../source/main.c",
        ],
    }
    assert compile_working_directory(row) == "/target/build"
    argv, replaced = compile_argv(row)
    assert argv[:4] == ("/usr/bin/goto-cc", "-c", "-I/target/build", "-I/target/source")
    assert "-std=gnu11" in argv
    assert argv[-3:] == ("/target/source/main.c", "-o", "/scratch/unit.goto")
    for preserved in ("-fPIC", "-fPIE", "-pthread", "-mfpmath=sse", "-msse", "-msse2", "-O2",
                      "-fstack-protector-strong", "-fvisibility=hidden", "-pipe"):
        assert preserved in argv
    for stripped in ("-fdiagnostics-color=always", "-Wall", "-Winvalid-pch", "-g", "-MD", "-MQ", "-MF"):
        assert stripped not in argv
        assert stripped in replaced

    with pytest.raises(CompileRejected):
        compile_working_directory({"file": "/target/source/main.c", "directory": "/etc"})
    with pytest.raises(CompileRejected, match=r"C\+\+98/03"):
        compile_argv({"file": "/target/source/main.cpp", "arguments": ["c++", "-std=c++17", "/target/source/main.cpp"]})

    executor = FakeExecutor(unit.job.run_root)
    engine = Analysis(unit, settings(), executor_factory=lambda *_: executor)
    staged = unit.job.attempt_root / "staged"
    stage_source(scope, staged, settings())
    results = engine.translation_unit(scope, row, [SEED], staged)
    assert results[0]["judgment"] == "bounded_pass"
    goto_cc_req = executor.requests[0]
    assert goto_cc_req.argv[4] == "/usr/bin/goto-cc"
    assert goto_cc_req.working_directory == "/target/build"


def test_e6_4c_stage_source_filters_assets_and_mounts_verified_build_and_sysroot(tmp_path):
    scope, row, unit = fixture(tmp_path)
    header = scope.case_root / "source/limits"
    header.write_text("#define MAX_VAL 10\n")
    changelog = scope.case_root / "source/ChangeLog"
    changelog.write_bytes(b"x" * 2048)
    asset = scope.case_root / "source/data/terrain.blend"
    asset.parent.mkdir(parents=True, exist_ok=True)
    asset.write_bytes(b"B" * 8192)

    build_dir = scope.case_root / "build"
    build_dir.mkdir(parents=True, exist_ok=True)
    (build_dir / "fc_config.h").write_text("#define HAVE_CONFIG 1\n")
    sysroot_dir = scope.case_root / "sysroot/usr/include"
    sysroot_dir.mkdir(parents=True, exist_ok=True)
    (sysroot_dir / "curl.h").write_text("typedef void CURL;\n")
    (sysroot_dir / "curl_alias.h").symlink_to("curl.h")

    files = (
        *scope.files,
        {"target_path": "native/limits", "scratch_path": "source/limits", "sha256": file_sha256(header)},
        {"target_path": "native/ChangeLog", "scratch_path": "source/ChangeLog", "sha256": file_sha256(changelog)},
        {"target_path": "native/data/terrain.blend", "scratch_path": "source/data/terrain.blend", "sha256": file_sha256(asset)},
    )
    rich_scope = replace(scope, files=files)
    tight_settings = settings(max_source_bytes=1024)
    destination = tmp_path / "staged"
    staged_paths = stage_source(rich_scope, destination, tight_settings)
    staged_rels = {p.relative_to(destination).as_posix() for p in staged_paths}
    assert staged_rels == {"source/main.c", "source/limits"}
    assert not (destination / "source/data/terrain.blend").exists()
    assert not (destination / "source/ChangeLog").exists()
    assert (destination / "build").is_dir()
    assert (destination / "sysroot").is_dir()

    bad_scope = replace(rich_scope, files=(*files, {"target_path": "native/bad.png", "scratch_path": "source/../bad.png", "sha256": "0" * 64}))
    with pytest.raises(ValueError, match="invalid accepted source-map path"):
        stage_source(bad_scope, tmp_path / "bad_staged", tight_settings)

    executor = FakeExecutor(unit.job.run_root)
    engine = Analysis(unit, tight_settings, executor_factory=lambda *_: executor)
    results = engine.translation_unit(rich_scope, row, [SEED], destination)
    assert results[0]["judgment"] == "bounded_pass"
    mounts = {(m.source.resolve(), m.target, m.read_only) for m in executor.requests[0].extra_mounts}
    assert mounts == {
        (build_dir.resolve(), "/target/build", True),
        ((scope.case_root / "sysroot").resolve(), "/target/sysroot", True),
    }

    outside = tmp_path / "outside.h"
    outside.write_text("/* escape */\n")
    (sysroot_dir / "escape.h").symlink_to(outside)
    engine_escape = Analysis(unit, tight_settings, executor_factory=lambda *_: executor)
    with pytest.raises(ValueError, match="escapes sysroot"):
        engine_escape.translation_unit(rich_scope, row, [SEED], destination)
    (sysroot_dir / "escape.h").unlink()

    (build_dir / "bad_link.h").symlink_to(build_dir / "fc_config.h")
    engine_build_link = Analysis(unit, tight_settings, executor_factory=lambda *_: executor)
    with pytest.raises(ValueError, match="symlink in accepted build path"):
        engine_build_link.translation_unit(rich_scope, row, [SEED], destination)


def test_e6_4d_selective_manifest_validation_skips_unrelated_shards_across_units(tmp_path, monkeypatch):
    from appsec_review.retrieval import EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, SourceLocation, write_manifest
    from appsec_review.retrieval import index as retrieval_index

    harness = runtime_fixture(tmp_path)
    unrelated_shard = harness.root / "data/indices/analysis/unrelated_ast.sqlite"
    builder = IndexBuilder(unrelated_shard, name="analysis", fingerprint="d" * 64,
                           target_snapshot="f" * 64, shard_id="unrelated-ast")
    loc = SourceLocation("f" * 64, "native/main.c", "e" * 64, 0, 10, 1, 1, 1, 1,
                         producer_location={}, mapping_method="fixture", confidence=1.0)
    builder.add_entity(EntityRecord(
        LogicalIdentity.parse("asr:ast_node:" + "d" * 64), "ast", "node", "unrelated ast node",
        {"kind": "translation_unit"}, loc))
    ast_digest = builder.build()
    ast_identity = IndexIdentity("analysis", "appsec-review/retrieval-index/2", ast_digest, "d" * 64,
                                 unrelated_shard.relative_to(harness.root).as_posix(),
                                 {"job": "job_tree_sitter_ast", "unit": "parse"}, (), "unrelated-ast")

    input_manifest_rel = harness.claim["input_manifest_path"]
    input_manifest_path = harness.root / input_manifest_rel
    existing = json.loads(input_manifest_path.read_bytes())
    existing_identities = [
        IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))})
        for raw in existing["indexes"]
    ]
    write_manifest(input_manifest_path, run_id=existing["run_id"], target_snapshot=existing["target_snapshot"],
                   target_root=Path(existing["target_root"]), indexes=[*existing_identities, ast_identity])
    new_sha = file_sha256(input_manifest_path)
    harness.claim["input_manifest_sha256"] = new_sha
    claim_path = harness.root / harness.claim["attempt_path"] / "claim.json"
    claim_doc = json.loads(claim_path.read_bytes())
    claim_doc["input_manifest_sha256"] = new_sha
    from appsec_review.storage import canonical_json
    claim_path.chmod(0o600)
    claim_path.write_bytes(canonical_json(claim_doc))

    validated_shards: list[tuple[str, str]] = []
    real_validate = retrieval_index._validate_payload_database

    def spy_validate(run_root, database, identity, document, **kwargs):
        validated_shards.append((identity.producer.get("job", ""), identity.shard_id))
        return real_validate(run_root, database, identity, document, **kwargs)

    monkeypatch.setattr(retrieval_index, "_validate_payload_database", spy_validate)
    from appsec_review.jobs.job_cbmc_analysis import job as cbmc_job
    monkeypatch.setattr(cbmc_job, "_validate_payload_database", spy_validate)

    run_units(harness)
    assert all(job_name != "job_tree_sitter_ast" for job_name, _ in validated_shards), validated_shards
    assert ("job_evidence_collection", "seeds") in validated_shards
    assert any(job_name == "job_cbmc_analysis" for job_name, _ in validated_shards)
