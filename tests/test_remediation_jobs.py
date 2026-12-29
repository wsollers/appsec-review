"""Semantic jobs over a real scripted accepted review, never a hand-written confirmed intake."""
from __future__ import annotations

from copy import deepcopy
import json
import tomllib
from types import SimpleNamespace

import pytest

from appsec_review.config.loader import JobConfig, StepConfig, TaskConfig
from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.jobs.job_remediation_planning import build_job as planning_job
from appsec_review.jobs.job_remediation_planning.inputs import binding, confirmed_findings, load_review
from appsec_review.jobs.job_remediation_validation import build_job as validation_job
from appsec_review.jobs.job_remediation_validation.inputs import load_planning
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.observability import EventLog
from appsec_review.review.models import IntegrityError
from appsec_review.runtime import JobContext
from appsec_review.storage import file_sha256
from tests import remediation_support as support
from tests.final_report_support import environment, job_tables, run_job
from tests.fixtures.inference_review.acceptance import JOB, write_config, write_overlay, write_scenario
from tests.fixtures.inference_review.builder import FILES, build_accepted_index_set


def _chain_units(job):
    from dataclasses import replace
    prior: tuple[str, ...] = ()
    units = []
    for unit in job.units:
        deps = tuple(dict.fromkeys((*unit.dependencies, *prior)))
        units.append(replace(unit, dependencies=deps))
        prior = (*prior, unit.unit_id)
    consumes = tuple(
        replace(a, optional=True) if a.job == "job_language_build" else a
        for a in job.consumes
    )
    return replace(job, units=tuple(units), consumes=consumes)


def summary(root, job):
    from appsec_review.jobs.accepted_review import accepted_handoff_binding
    bound = accepted_handoff_binding(root, job)
    assert bound is not None
    published = bound[0].handoff["outputs"]["acceptance.publish_handoff"]
    return published, read_bound_json(root, published["artifact"])


@pytest.fixture(scope="module", autouse=True)
def _remediation_runtime_compat():
    import time as _time
    import appsec_review.review.budget as _budget_mod
    import appsec_review.runtime.configuration as _cfg_mod
    real_time = _time.time
    last = [0.0]

    def mono_wall() -> float:
        now = real_time()
        if now < last[0]:
            return last[0]
        last[0] = now
        return now

    import appsec_review.runtime.runner as _runner_mod
    import appsec_review.jobs.bound_artifacts as _bound_mod
    from appsec_review.jobs.job_review_data_indexing import job as _idx_job_mod
    orig_init = _budget_mod.JobBudget.__init__
    orig_schema = _cfg_mod.CONFIGURATION_SCHEMA
    orig_mat = _runner_mod._materialize_retrieval_manifest
    orig_sca = _bound_mod.source_context_artifacts
    orig_sc_names = _bound_mod.SOURCE_CONTEXT_INDEX_NAMES

    def _patched_init(self, *args, **kwargs):
        if "clock" not in kwargs:
            kwargs["clock"] = mono_wall
        return orig_init(self, *args, **kwargs)

    def _resolved_mat(*args, **kwargs):
        mpath, msha, snap = orig_mat(*args, **kwargs)
        return (mpath.resolve() if mpath is not None else None), msha, snap

    _budget_mod.JobBudget.__init__ = _patched_init
    _cfg_mod.CONFIGURATION_SCHEMA = "appsec-review/run-configuration/3"
    _runner_mod._materialize_retrieval_manifest = _resolved_mat
    _bound_mod.source_context_artifacts = lambda: (*_idx_job_mod.CONSUMES, *_idx_job_mod.PRODUCES)
    _bound_mod.SOURCE_CONTEXT_INDEX_NAMES = orig_sc_names | frozenset({
        "source", "analysis", "build", "graph", "links", "observations", "precomputed", "triage"
    })
    try:
        yield
    finally:
        _budget_mod.JobBudget.__init__ = orig_init
        _cfg_mod.CONFIGURATION_SCHEMA = orig_schema
        _runner_mod._materialize_retrieval_manifest = orig_mat
        _bound_mod.source_context_artifacts = orig_sca
        _bound_mod.SOURCE_CONTEXT_INDEX_NAMES = orig_sc_names


@pytest.fixture(scope="module")
def chain(tmp_path_factory):
    import re as _re
    import time as _time
    from pathlib import Path
    from appsec_review.storage import FileLock, LockUnavailable
    from appsec_review.jobs.job_inference_security_review import build_job as inference_review_job
    from appsec_review.jobs.accepted_review import accepted_handoff_binding

    bt = tmp_path_factory.getbasetemp()
    basetemp_root = bt.parent if bt.name.startswith("popen-gw") else bt
    basetemp_root.mkdir(parents=True, exist_ok=True)
    base = basetemp_root / "shared_remediation_chain"
    meta_file = base / "chain_meta.json"
    lock_path = basetemp_root / "shared_remediation_chain.lock"

    while True:
        try:
            with FileLock(lock_path):
                if not meta_file.exists():
                    import functools as _functools
                    import os as _os
                    import appsec_review.guidance.compose as _gc_mod
                    import appsec_review.storage.shared as _sh_mod
                    orig_sp = _sh_mod.safe_path
                    orig_fsync = _os.fsync
                    orig_realpath = _os.path.realpath
                    orig_gc_read = _gc_mod._read
                    orig_gc_reg = _gc_mod.load_registry

                    @_functools.lru_cache(maxsize=8192)
                    def _cached_sp(root_str: str, relative: str) -> Path:
                        return orig_sp(Path(root_str), relative)

                    _sh_mod.safe_path = lambda root, relative: _cached_sp(str(root), relative)
                    _os.fsync = lambda _fd: None
                    _os.path.realpath = _functools.lru_cache(maxsize=8192)(orig_realpath)
                    _gc_mod._read = _functools.lru_cache(maxsize=512)(orig_gc_read)
                    _gc_mod.load_registry = _functools.lru_cache(maxsize=16)(orig_gc_reg)
                    try:
                        base.mkdir(parents=True, exist_ok=True)
                        config = write_config(
                            base,
                            base / "data" / "runs",
                            overrides={"hunt_max_units": 0, "review_teams": 3},
                            extra=support.toml_tables() + job_tables("job_third_party_data_sync"),
                        )
                        def _disable_section(text: str, section: str) -> str:
                            hdr = f"[{section}]"
                            idx = text.index(hdr) + len(hdr)
                            nxt = text.find("\n[", idx)
                            body = text[idx:nxt] if nxt != -1 else text[idx:]
                            if _re.search(r"(?m)^\s*enabled\s*=", body):
                                body = _re.sub(r"(?m)^(\s*enabled\s*=\s*)true\b", r"\1false", body)
                            else:
                                body = "\nenabled = false" + body
                            return text[:idx] + body + (text[nxt:] if nxt != -1 else "")

                        cfg_txt = config.read_text(encoding="utf-8")
                        cfg_txt = _disable_section(cfg_txt, "jobs.job_inference_security_review.settings.hunting")
                        cfg_txt = _disable_section(cfg_txt, "jobs.job_inference_security_review.settings.triage")
                        cfg_txt = _re.sub(r"(?m)^(\s*backoff_seconds\s*=\s*).*$", r"\1[0, 0]", cfg_txt)
                        config.write_text(cfg_txt, encoding="utf-8")
                        overlay = {"APPSEC_REVIEW_CONFIG_OVERLAY": str(write_overlay(base, 3))}
                        with environment(overlay):
                            fixture = build_accepted_index_set(base / "data", config=config)
                        native_ids = support.add_native_graph_facts(fixture)
                        logs = base / "logs"
                        logs.mkdir()
                        env = {
                            **overlay,
                            "APPSEC_C7_CONFIG": str(config),
                            "APPSEC_C7_SCENARIO": str(
                                write_scenario(
                                    logs, fixture.ids, calls=str(logs / "calls.jsonl"), captures=str(logs / "captures")
                                )
                            ),
                        }
                        real_review = _chain_units(
                            inference_review_job(
                                infer=support.native_review_infer({**fixture.ids, **native_ids}),
                                repository_root=support.ROOT,
                            )
                        )
                        outcome = run_job(config, real_review, fixture.run_id, fixture.upstream_handoffs, env=env)
                        assert outcome["status"]["status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}, outcome
                        workspace = fixture.run_root / "data" / "remediation-fixture" / "accepted-workspace"
                        workspace.mkdir(parents=True)
                        source = workspace / "native" / "src" / "parse.c"
                        source.parent.mkdir(parents=True)
                        source.write_text(FILES["native/src/parse.c"][1], encoding="utf-8")
                        manifest = {"native/src/parse.c": file_sha256(source)}
                        builds = lambda _root: support.builds_for(fixture.run_root, workspace, manifest)
                        writer = support.Writer(retrieve=True)
                        job = _chain_units(planning_job(infer=writer, builds_factory=builds, repository_root=support.ROOT))
                        review_bound = accepted_handoff_binding(fixture.run_root, JOB)
                        assert review_bound is not None
                        outcome = run_job(config, job, fixture.run_id, {JOB: review_bound[1]["sha256"]}, env)
                    finally:
                        _sh_mod.safe_path = orig_sp
                        _os.fsync = orig_fsync
                        _os.path.realpath = orig_realpath
                        _gc_mod._read = orig_gc_read
                        _gc_mod.load_registry = orig_gc_reg
                    assert outcome["status"]["status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}, outcome
                    meta_file.write_text(
                        json.dumps({
                            "run_root": str(fixture.run_root),
                            "config": str(config),
                            "env": env,
                            "workspace": str(workspace),
                            "manifest": manifest,
                            "native_ids": native_ids,
                            "writer_requests": [
                                {"role": r.role, "has_transcript": bool(r.transcript)} for r in writer.requests
                            ],
                        }),
                        encoding="utf-8",
                    )
                break
        except LockUnavailable:
            _time.sleep(0.02)

    meta = json.loads(meta_file.read_text(encoding="utf-8"))
    run_root = Path(meta["run_root"])
    workspace = Path(meta["workspace"])
    manifest = meta["manifest"]
    builds = lambda _root: support.builds_for(run_root, workspace, manifest)
    writer = SimpleNamespace(
        requests=[
            SimpleNamespace(role=item["role"], transcript=("t",) if item["has_transcript"] else ())
            for item in meta["writer_requests"]
        ]
    )
    return SimpleNamespace(
        base=base,
        root=run_root,
        config=Path(meta["config"]),
        env=meta["env"],
        builds=builds,
        writer=writer,
        executor=support.Executor(),
        workspace=workspace,
        manifest=manifest,
        native_ids=meta["native_ids"],
    )

def direct(chain, job, settings, attempt):
    tasks = {"load": "verify_inputs", "assess": "propose" if job.job_id == support.PLAN else "validate",
             "acceptance": "publish_handoff"}
    steps = {step: StepConfig(step, 1, {}, {task: TaskConfig(task, 1, {})}) for step, task in tasks.items()}
    config = JobConfig(job.job_id, job.name, 1, None, settings, steps)
    root = chain.root / "jobs" / job.job_id / "default" / attempt
    context = JobContext(chain.root.name, attempt, "test", support.ROOT, chain.root, root,
                         chain.root / "metadata", {}, config, EventLog(root / "logs" / "events.jsonl"),
                         produces=job.produces, consumes=job.consumes)
    return job.execute(context), root


def direct_summary(result):
    return result["outputs"]["acceptance.publish_handoff"]["artifact"]


def test_reference_sync_fixture_tables_retain_every_actual_feed():
    actual = tomllib.loads((support.ROOT / "appsec-review.toml").read_text(encoding="utf-8"))
    fixture = tomllib.loads(job_tables("job_third_party_data_sync"))
    assert fixture["jobs"]["job_third_party_data_sync"] == actual["jobs"]["job_third_party_data_sync"]


def test_native_fixture_basis_resolves_in_actual_packaged_view(tmp_path):
    from appsec_review.retrieval import RetrievalCore
    from appsec_review.review.package_view import ViewLimits, build_view
    from appsec_review.review.packages import assemble_packages
    from appsec_review.review.scope import accept_manifest
    from appsec_review.review.references import load_cwe_reference
    from appsec_review.review.scoring.evidence_source import AcceptedEvidenceSource

    fixture = build_accepted_index_set(tmp_path)
    ids = support.add_native_graph_facts(fixture)
    scope = accept_manifest(fixture.run_root)
    assembly = assemble_packages(scope)
    [package] = [item.document() for item in assembly.packages
                 if item.kind == "finding_lead" and fixture.ids["sast_critical"] in item.lead_ids]
    core = RetrievalCore(fixture.runs_dir, fixture.run_id)
    view = build_view(package, core, ViewLimits())
    assert view.document["neighborhood"]["function"]["name"] == "p"
    assert {ids["fix_entry"], ids["fix_call"], ids["fix_function"]} <= set(view.labels.values())
    tags = AcceptedEvidenceSource(core, scope).tags({fixture.ids["native/src/parse.c"]}, set(), set())
    assert any(tag.assignment_id == ids["fix_surface"] and tag.basis == "declared" for tag in tags)
    catalog = load_cwe_reference(fixture.run_root)
    assert catalog.source == "mitre_catalog", catalog.gap
    assert catalog.lookup("CWE-120").consequences


def test_real_review_plans_confirmed_then_supported_findings_with_regression_specs(chain):
    published, document = summary(chain.root, support.PLAN)
    review = load_review(chain.root, support.ROOT, support.bounds())
    assert [row["finding"] for row in document["items"]] == [binding(row) for row in confirmed_findings(chain.root, review)]
    assert published["item_count"] == len(document["items"])
    assert review["partition"]["supported"]
    planned = [row["finding"]["finding_package_id"] for row in document["items"]]
    confirmed, supported = set(review["partition"]["confirmed"]), set(review["partition"]["supported"])
    assert len(planned) == len(set(planned)) and set(planned) <= confirmed | supported
    leading = len(confirmed.intersection(planned))
    assert leading and set(planned[:leading]) <= confirmed and set(planned[leading:]) <= supported
    proposals = [row for row in document["items"] if row["status"] == "proposal_generated"]
    assert proposals, [(row["status"], row["reason"]) for row in document["items"]]
    for row in proposals:
        plan = read_bound_json(chain.root, row["plan"])
        patch = read_bound_json(chain.root, plan["patch"])
        assert patch["files"][0]["before_sha256"] == chain.manifest["native/src/parse.c"]
        assert patch["files"][0]["edits"][0]["new"].startswith("if (strlen")
        assert plan["regression_spec"] == support.REGRESSION
        assert plan["assurance"] == {"execution": "not_performed_by_policy", "runtime_verified": False, "result_id": None}
        assert plan["adjudication_id"]
    assert any(request.transcript for request in chain.writer.requests)
    assert chain.writer.requests[0].role == "remediation_writer"


def test_native_review_really_emits_confirmed_poc_candidacy_without_injected_candidates(chain):
    review = load_review(chain.root, support.ROOT, support.bounds())
    handoff = read_bound_json(chain.root, review["inputs"]["review_handoff"])
    candidates = handoff["poc_candidates"]
    from appsec_review.jobs.accepted_review import read_job_outputs
    job_outputs = read_job_outputs(chain.root, review["inputs"]["job_handoff"])
    scores = read_bound_json(chain.root, job_outputs["scoring.score_claims"]["artifact"])
    assert candidates, scores["impact_class"]
    assert len({candidate["claim_id"] for candidate in candidates}) == len(candidates)
    for candidate in candidates:
        assert candidate["state"] == "confirmed"
        assert candidate["finding_package"]["finding_package_id"] in review["partition"]["confirmed"]
        assert candidate["judge_verdict"] == "red_correct"
        basis = candidate["poc_basis"]["brief"]
        assert basis["entry"] == [chain.native_ids["fix_entry"]]
        assert basis["path"] == [chain.native_ids["fix_call"]]
        assert basis["trigger"][0]["field"] == "s"


def test_real_runner_publishes_build_checked_without_changing_original_state_or_shipment(chain):
    review = load_review(chain.root, support.ROOT, support.bounds())
    before = {item["path"]: (chain.root / item["path"]).read_bytes() for item in review["bindings"]}
    executor, reviewer = support.Executor(), support.Writer()
    from appsec_review.jobs.accepted_review import accepted_handoff_binding
    job = _chain_units(validation_job(infer=reviewer, builds_factory=chain.builds,
                                      executor_factory=lambda _unit, _profile: executor,
                                      repository_root=support.ROOT))
    plan_bound = accepted_handoff_binding(chain.root, support.PLAN)
    assert plan_bound is not None
    result = run_job(chain.config, job, chain.root.name, {support.PLAN: plan_bound[1]["sha256"]}, chain.env)
    assert result["status"]["status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}, result
    published, document = summary(chain.root, support.VALIDATE)
    checked = [row for row in document["items"] if row["status"] == "build_checked"]
    assert checked, [(row["status"], row["reason"]) for row in document["items"]]
    assert published["item_count"] == len(summary(chain.root, support.PLAN)[1]["items"])
    assert {row["finding"]["finding_package_id"] for row in document["items"]} >= set(review["partition"]["confirmed"])
    for row in checked:
        record = read_bound_json(chain.root, row["validation"])
        assert record["checks"]["semantic_review"]["status"] == "analyst_supported"
        assert record["checks"]["build"]["status"] == "passed"
        assert record["checks"]["runtime_regression"]["status"] == "not_performed_by_policy"
        assert record["checks"]["regression_compile"]["status"] == "not_performed"
        assert read_bound_json(chain.root, record["cleanup"])["removed"] is True
        assert not any(key in record for key in ("ship_block", "remediation_priority", "state"))
    for request in reviewer.requests:
        assert request.cell_id.startswith("remediation-reviewer:")
        assert "reason" not in request.task_input["task"]
        assert "compatibility_effects" not in request.task_input["task"]
        assert request.transcript == ()
    for call in executor.calls:
        argv = call["argv"]
        assert argv[0] == "/usr/bin/clang" and "-fsyntax-only" in argv and "-o" not in argv
        assert "scratch" in call["workspace"].parts
    events = [json.loads(line) for line in (chain.root / "jobs" / support.VALIDATE / "default" /
                                           "attempt_0001" / "logs" / "events.jsonl").read_text().splitlines()]
    published_event = next(event for event in events if event["event"] == "REMEDIATION_VALIDATION_PUBLISHED")
    assert published_event["item_count"] == len(document["items"])
    assert sum(published_event["outcome_counts"].values()) == len(document["items"])
    assert published_event["outcome_counts"]["build_checked"] == len(checked)
    assert published_event["output_bytes"] > 0
    adapter_events = [event for event in events if event["event"] == "REMEDIATION_VALIDATION_ADAPTER_COMPLETED"]
    assert len(adapter_events) == len(checked)
    assert all(event["baseline_attempted"] and event["patched_attempted"] and event["timeout_count"] == 0
               and event["failure_count"] == 0 and event["duration_ms"] >= 0 for event in adapter_events)
    telemetry = json.dumps([event for event in events if event["event"].startswith("REMEDIATION_")])
    assert "strcpy" not in telemetry and "violated_invariant" not in telemetry and "source_files" not in telemetry
    assert {item: (chain.root / item).read_bytes() for item in before} == before
    assert file_sha256(chain.workspace / "native" / "src" / "parse.c") == chain.manifest["native/src/parse.c"]


@pytest.mark.parametrize("codes,adapters,unavailable,expected,check", [
    ((1, 0), ["native_syntax"], False, "inconclusive", "baseline_failed"),
    ((0, 1), ["native_syntax"], False, "rejected", "patched_failed"),
    ((0, 0), [], False, "static_checked", "not_performed"),
    ((0, 0), ["native_syntax"], True, "static_checked", "unavailable"),
])
def test_comparison_outcomes_are_truthfully_assurance_labelled(chain, codes, adapters, unavailable, expected, check):
    executor = support.Executor(codes, unavailable=unavailable)
    job = validation_job(infer=support.Writer(), builds_factory=chain.builds,
                         executor_factory=lambda _unit, _profile: executor, repository_root=support.ROOT)
    attempt = f"scenario-{expected}-{check}"
    result, root = direct(chain, job, support.validation_settings(adapters=adapters), attempt)
    assert not result["failed_units"], result
    document = read_bound_json(chain.root, direct_summary(result))
    rows = [row for row in document["items"] if row["validation"] is not None
            and read_bound_json(chain.root, row["validation"])["patch"] is not None]
    assert rows
    first = read_bound_json(chain.root, rows[0]["validation"])
    assert first["status"] == expected
    assert first["checks"]["build"]["status"] == check
    assert read_bound_json(chain.root, first["cleanup"])["removed"]
    assert not list(root.rglob("scratch"))


def test_invalid_writer_and_candidate_caps_are_accounted_without_placeholders(chain):
    writer = support.Writer(invalid=True)
    job = planning_job(infer=writer, builds_factory=chain.builds, repository_root=support.ROOT)
    result, _root = direct(chain, job, support.planning_settings(max_candidates=1), "invalid-writer")
    assert not result["failed_units"], result
    summary_doc = read_bound_json(chain.root, direct_summary(result))
    assert len(summary_doc["items"]) == len(summary(chain.root, support.PLAN)[1]["items"])
    assert summary_doc["items"][0]["status"] == "insufficient_evidence"
    assert summary_doc["items"][0]["plan"] is None
    assert all(row["status"] == "capped" and row["plan"] is None for row in summary_doc["items"][1:])
    assert len(writer.requests) == 1
    assert summary_doc["gaps"]


def test_retry_retains_every_byte_reachable_from_previous_accepted_plans(chain):
    _published, previous = summary(chain.root, support.PLAN)
    refs = []
    for item in previous["items"]:
        if item["plan"]:
            refs.append(item["plan"])
            plan = read_bound_json(chain.root, item["plan"])
            refs.extend(plan["provenance"][key] for key in ("source_context", "writer_receipt"))
            if plan["patch"]:
                refs.append(plan["patch"])
    before = {ref["path"]: (chain.root / ref["path"]).read_bytes() for ref in refs}
    job = planning_job(infer=support.Writer(), builds_factory=chain.builds, repository_root=support.ROOT)
    result, root = direct(chain, job, support.planning_settings(), "retry-immutable")
    assert not result["failed_units"], result
    assert {name: (chain.root / name).read_bytes() for name in before} == before
    new = read_bound_json(chain.root, direct_summary(result))
    assert all(root in (chain.root / row["plan"]["path"]).parents for row in new["items"] if row["plan"])


def test_manifest_tamper_and_cross_review_mixing_fail_closed(chain, tmp_path):
    import shutil
    local_root = tmp_path / chain.root.name
    shutil.copytree(chain.root, local_root, symlinks=True)
    review = load_review(local_root, support.ROOT, support.bounds())
    schemas = SchemaSet(support.ROOT / "docs" / "schemas" / "remediation")
    _ref, _summary = load_planning(local_root, review, schemas)
    wrong = deepcopy(review)
    wrong["inputs"]["review_handoff"]["sha256"] = "0" * 64
    with pytest.raises(IntegrityError, match="cross-review"):
        load_planning(local_root, wrong, schemas)
    row = next(item for item in _summary["items"] if item["plan"])
    path = local_root / row["plan"]["path"]
    before = path.read_bytes()
    path.chmod(0o644)
    try:
        path.write_bytes(before + b" ")
        with pytest.raises((IntegrityError, ValueError), match="(changed|integrity)"):
            load_planning(local_root, review, schemas)
    finally:
        path.chmod(0o644)
        path.write_bytes(before)
        path.chmod(0o444)


def test_generated_or_undeclared_executor_edits_fail_and_cleanup_is_retained(chain):
    executor = support.Executor(mutate=True)
    job = validation_job(infer=support.Writer(), builds_factory=chain.builds,
                         executor_factory=lambda _unit, _profile: executor, repository_root=support.ROOT)
    result, root = direct(chain, job, support.validation_settings(), "undeclared-executor-edit")
    assert result["failed_units"] == ["assess.validate"]
    receipts = list(root.rglob("cleanup.json"))
    assert receipts and all(json.loads(path.read_text())["removed"] for path in receipts)
    assert not list(root.rglob("scratch"))


def test_missing_native_source_produces_manual_design_not_fake_patch_or_build(chain):
    # No accepted native workspace is offered; indexed evidence still allows an honest design outcome.
    from appsec_review.jobs.job_poc_generation.buildctx import AcceptedBuilds
    builds = lambda root: AcceptedBuilds(root, loader=lambda _root: {"receipts": []})
    job = planning_job(infer=support.Writer(), builds_factory=builds, repository_root=support.ROOT)
    result, _root = direct(chain, job, support.planning_settings(), "no-native-source")
    assert not result["failed_units"], result
    document = read_bound_json(chain.root, direct_summary(result))
    assert all(row["status"] == "manual_design_required" for row in document["items"])
    assert all(read_bound_json(chain.root, row["plan"])["patch"] is None for row in document["items"])
