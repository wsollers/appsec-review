"""Focused unit tests for deduplicating lane package assembly in job_inference_security_review."""
from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import gc
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import shutil
import signal
import sys
import threading
import time
from types import FunctionType, ModuleType, SimpleNamespace
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.runtime.artifacts import iter_instance_gaps
from appsec_review.jobs.job_inference_security_review import job as job_mod
from appsec_review.jobs.job_inference_security_review.job import JOB_ID, PRODUCES, _read, build_job
from appsec_review.observability import EventLog
from appsec_review.retrieval.core import resolve_accepted_manifest
from appsec_review.review import hunt_plan, packages as packages_mod
from appsec_review.review.lead_first_check import first_check_states
from appsec_review.review.lead_triage import assessments_from_document
from appsec_review.review.lead_families import collect_leads
from appsec_review.review.models import IntegrityError, Lane
from appsec_review.review.packages import (
    PackageSettings,
    assemble_packages as real_assemble_packages,
    publish_packages as real_publish_packages,
    verify_package_manifest,
)
from appsec_review.review.references import load_cwe_reference
from appsec_review.review.scope import accept_manifest
from appsec_review.review.slicing.sources import AcceptedSliceSources
from appsec_review.retrieval.core import RetrievalCore
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.units import UnitContext
from appsec_review.storage import atomic_json, bounded_file_lock, file_sha256
from appsec_review.storage.shared import publication_scope
from appsec_review.storage.validation import validation_scope
from tests.fixtures.inference_review.acceptance import ROOT
from tests.fixtures.inference_review.fake_infer import ScriptedInfer
from tests.review.test_team_handler import (
    build_accepted_index_set,
    job_tables,
    write_config,
)

PRE_ASSEMBLY_UNITS = (
    "scope.accept_manifest",
    "scope.assemble_scope",
    "triage.lead_severity",
    "packages.plan_hunt_campaign",
)


@pytest.fixture(autouse=True)
def _no_fsync_in_unit_handlers(monkeypatch) -> None:
    monkeypatch.setattr(os, "fsync", lambda _fd: None)


def _assembly_settings(base_settings):
    return replace(
        base_settings,
        teams=replace(base_settings.teams, review_teams=1, red_per_team=1, blue_per_team=1, verifier_per_team=1),
        lanes=replace(
            base_settings.lanes,
            lead_admission=("critical", "high"),
            lead_admission_kev=False,
            hunt_max_units=1,
        ),
        hunting=replace(base_settings.hunting, enabled=False),
        triage=replace(base_settings.triage, enabled=False),
        packages=replace(base_settings.packages, slice_strategies=("lexical_identifiers",)),
        result_cache=replace(base_settings.result_cache, enabled=False),
    )


def _make_job_ctx(
    run_root: Path,
    config_path: Path,
    run_id: str,
    *,
    typed_settings: Any,
    attempt_id: str = "attempt_0001",
) -> JobContext:
    cfg_manifest_path = run_root / "data" / "configuration" / "manifest.json"
    manifest_doc = json.loads(cfg_manifest_path.read_text(encoding="utf-8"))
    if manifest_doc.get("schema") == "appsec-review/run-configuration/3":
        manifest_doc["schema"] = "appsec-review/run-configuration/2"
        atomic_json(cfg_manifest_path, manifest_doc)
    resolved_doc = json.loads((run_root / "data" / "configuration" / "resolved.json").read_text(encoding="utf-8"))
    with validation_scope(run_root):
        in_manifest_path, in_manifest_sha = resolve_accepted_manifest(run_root)
    target_snapshot = json.loads(in_manifest_path.read_text(encoding="utf-8"))["target_snapshot"]

    cfg = load_config(config_path).job(JOB_ID)
    cfg = replace(
        cfg,
        settings=resolved_doc["jobs"][JOB_ID]["settings"],
        typed_settings=typed_settings,
    )
    attempt_rel = f"jobs/{JOB_ID}/default/{attempt_id}"
    attempt_root = run_root / attempt_rel
    attempt_root.mkdir(parents=True, exist_ok=True)
    (attempt_root / "claim.json").write_text(
        json.dumps(
            {
                "schema": "appsec-review/attempt-claim/2",
                "run_id": run_id,
                "job_id": JOB_ID,
                "instance": "default",
                "attempt_id": attempt_id,
                "attempt_path": attempt_rel,
                "orchestration": {},
                "repository_root": str(ROOT),
                "source_fingerprint": "none",
                "evidence_target_snapshot": target_snapshot,
                "input_manifest_path": in_manifest_path.relative_to(run_root).as_posix(),
                "input_manifest_sha256": in_manifest_sha,
                "resolved_config_sha256": manifest_doc["resolved_sha256"],
                "upstream_attempts": {},
            }
        ),
        encoding="utf-8",
    )
    return JobContext(
        run_id=run_id,
        attempt_id=attempt_id,
        trigger="cli",
        repository_root=ROOT,
        run_root=run_root,
        attempt_root=attempt_root,
        metadata_root=attempt_root / "meta",
        orchestration={},
        config=cfg,
        events=EventLog(attempt_root / "events.jsonl"),
        produces=PRODUCES,
        evidence_target_snapshot=target_snapshot,
        source_fingerprint="none",
        resolved_config_sha256=manifest_doc["resolved_sha256"],
        input_manifest_path=in_manifest_path,
        input_manifest_sha256=in_manifest_sha,
    )


def _run_unit(job, job_ctx: JobContext, unit_id: str, outputs: dict[str, Any], *, record_gaps: bool = False) -> dict[str, Any]:
    unit = next(item for item in job.units if item.unit_id == unit_id)
    step_id, task_id = unit_id.split(".", 1)
    unit_root = job_ctx.attempt_root / "steps" / step_id / "tasks" / task_id
    unit_root.mkdir(parents=True, exist_ok=True)
    u_ctx = UnitContext(
        job=job_ctx,
        unit_id=unit_id,
        step_id=step_id,
        task_id=task_id,
        unit_root=unit_root,
        outputs=outputs,
    )
    with publication_scope(job_ctx):
        result = dict(unit.handler(u_ctx))
    if record_gaps:
        for gap in result.get("gaps", ()):
            job_ctx.record_gap(gap, unit_id=unit_id)
    return result


@pytest.fixture(scope="session")
def _pre_assembly_template(tmp_path_factory):
    basetemp = Path(tmp_path_factory.getbasetemp())
    session_root = basetemp.parent if basetemp.name.startswith("popen-gw") else basetemp
    base = session_root / "dedup-pkg-assembly-template"
    ready = base / "ready.json"
    with pytest.MonkeyPatch.context() as mp:
        mp.delenv("APPSEC_REVIEW_CONFIG_OVERLAY", raising=False)
        mp.setattr(os, "fsync", lambda _fd: None)
        with bounded_file_lock(session_root / "dedup-pkg-assembly-template.lock", 60):
            if not ready.is_file():
                shutil.rmtree(base, ignore_errors=True)
                base.mkdir(parents=True, exist_ok=True)
                config_path = write_config(
                    base,
                    base / "runs",
                    overrides={"backoff_seconds": [0]},
                    extra=job_tables("job_third_party_data_sync"),
                )
                built = build_accepted_index_set(base, config=config_path, publish_v1_packages=False)
                run_root = base / "runs" / built.run_id
                base_s = load_config(config_path).job(JOB_ID).typed_settings
                settings = _assembly_settings(base_s)
                job = build_job(infer=ScriptedInfer({"ids": built.ids}), repository_root=ROOT)
                job_ctx = _make_job_ctx(run_root, config_path, built.run_id, typed_settings=settings)
                outputs: dict[str, Any] = {}
                for uid in PRE_ASSEMBLY_UNITS:
                    outputs[uid] = _run_unit(job, job_ctx, uid, outputs)
                ready.write_text(
                    json.dumps({"run_id": built.run_id, "ids": dict(built.ids), "outputs": outputs}),
                    encoding="utf-8",
                )
    meta = json.loads(ready.read_text(encoding="utf-8"))
    return SimpleNamespace(base=base, run_id=meta["run_id"], ids=dict(meta["ids"]), outputs=dict(meta["outputs"]))


def _clone_case(template, tmp_path: Path, *, attempt_id: str = "attempt_0001"):
    work = tmp_path / "work"
    run_root = work / "runs" / template.run_id
    shutil.copytree(template.base / "runs" / template.run_id, run_root)
    config_path = write_config(
        work,
        work / "runs",
        overrides={"backoff_seconds": [0]},
        extra=job_tables("job_third_party_data_sync"),
    )
    settings = _assembly_settings(load_config(config_path).job(JOB_ID).typed_settings)
    job = build_job(infer=ScriptedInfer({"ids": template.ids}), repository_root=ROOT)
    job_ctx = _make_job_ctx(run_root, config_path, template.run_id, typed_settings=settings, attempt_id=attempt_id)
    return job, job_ctx, settings, dict(template.outputs)


def _direct_reference_assembly(job_ctx: JobContext, settings: Any, pre_outputs: dict[str, Any], ref_dir: Path):
    accept_out = pre_outputs["scope.accept_manifest"]
    manifest_path = job_ctx.run_root / accept_out["manifest_path"]
    with publication_scope(job_ctx):
        scope = accept_manifest(
            job_ctx.run_root,
            manifest_path=manifest_path,
            manifest_sha256=accept_out["manifest_sha256"],
            dispositions=settings.source_dispositions,
        )
        triage_doc = _read(job_ctx.run_root, pre_outputs["triage.lead_severity"]["artifact"])
        collection = collect_leads(
            scope,
            assessments_from_document(triage_doc) if triage_doc.get("enabled") else None,
            filters=settings.lead_filters,
            first_check=first_check_states(triage_doc),
        )
        reference = load_cwe_reference(job_ctx.run_root)
        core = RetrievalCore(
            job_ctx.run_root.parent,
            job_ctx.run_id,
            manifest_sha256=accept_out["manifest_sha256"],
            manifest_path=manifest_path,
        )
        core.warm_shard_digests()
        plan_doc = _read(job_ctx.run_root, pre_outputs["packages.plan_hunt_campaign"]["artifact"])
        assembly = real_assemble_packages(
            scope,
            PackageSettings.from_review_settings(settings),
            collection=collection,
            cwe_reference=reference,
            slice_sources=AcceptedSliceSources(scope, core=core),
            behavior_core=core,
            hunt_selection=hunt_plan.selection_from_document(plan_doc),
            document_navigation=True,
        )
        ref_manifest = real_publish_packages(assembly, ref_dir, run_root=job_ctx.run_root)
    return assembly, ref_manifest, reference


def test_no_lane_review_starts_before_both_lanes_have_their_packages() -> None:
    job = build_job(infer=ScriptedInfer({"ids": {}}), repository_root=ROOT)
    both = {"packages.assemble_lead_packages", "packages.assemble_hunt_packages"}
    needs = {unit.unit_id: set(unit.dependencies) for unit in job.units}

    assert needs["lead_review.teams"] == both
    assert needs["hunt_review.teams"] == both
    # The club's claims are checked from the club's own records and need no package.
    assert needs["club_verification.verify_propositions"] == {"triage.lead_severity"}


def test_sequential_lane_package_assembly_calls_assemble_and_publish_once(
    _pre_assembly_template, tmp_path: Path, monkeypatch
) -> None:
    job, job_ctx, settings, outputs = _clone_case(_pre_assembly_template, tmp_path)

    counts = {"assemble": 0, "publish": 0}

    def counted_assemble(*args, **kwargs):
        counts["assemble"] += 1
        return real_assemble_packages(*args, **kwargs)

    def counted_publish(*args, **kwargs):
        counts["publish"] += 1
        return real_publish_packages(*args, **kwargs)

    monkeypatch.setattr(job_mod, "assemble_packages", counted_assemble)
    monkeypatch.setattr(job_mod, "publish_packages", counted_publish)

    lead_out = _run_unit(job, job_ctx, "packages.assemble_lead_packages", outputs, record_gaps=True)
    outputs["packages.assemble_lead_packages"] = lead_out
    hunt_out = _run_unit(job, job_ctx, "packages.assemble_hunt_packages", outputs, record_gaps=True)
    outputs["packages.assemble_hunt_packages"] = hunt_out
    job_ctx.close_gap_streams()

    assert counts["assemble"] == 1
    assert counts["publish"] == 1

    lead_doc = _read(job_ctx.run_root, lead_out["artifact"])
    hunt_doc = _read(job_ctx.run_root, hunt_out["artifact"])
    assert lead_doc["lane"] == Lane.LEAD.value
    assert hunt_doc["lane"] == Lane.HUNT.value
    assert lead_doc["packages"] and all(pkg["lane"] == "lead" for pkg in lead_doc["packages"])
    assert hunt_doc["packages"] and all(pkg["lane"] == "hunt" for pkg in hunt_doc["packages"])
    assert lead_doc["package_manifest"] == hunt_doc["package_manifest"]
    assert lead_doc["package_manifest_content_sha256"] == hunt_doc["package_manifest_content_sha256"]

    ref_dir = job_ctx.attempt_root / "ref-direct-assembly"
    ref_assembly, ref_manifest, _ref_cwe = _direct_reference_assembly(job_ctx, settings, outputs, ref_dir)

    published_manifest = job_ctx.run_root / lead_doc["package_manifest"]["path"]
    assert published_manifest.read_bytes() == ref_manifest.read_bytes()
    assert file_sha256(published_manifest) == file_sha256(ref_manifest)
    verify_package_manifest(published_manifest, run_root=job_ctx.run_root)

    expected_lead_ids = {p.package_id for p in ref_assembly.packages if p.lane == "lead"}
    expected_hunt_ids = {p.package_id for p in ref_assembly.packages if p.lane == "hunt"}
    assert {p["package_id"] for p in lead_doc["packages"]} == expected_lead_ids
    assert {p["package_id"] for p in hunt_doc["packages"]} == expected_hunt_ids
    for pkg in ref_assembly.packages:
        pkg_file = published_manifest.parent / "packages" / f"{pkg.package_id}.json"
        assert pkg_file.read_bytes() == pkg.body

    # Assembly gaps must be recorded once per gap across both lanes (no 2x duplication, no dropped gap).
    combined_gaps = list(lead_out["gaps"]) + list(hunt_out["gaps"])
    assert len(combined_gaps) == len(set(combined_gaps))
    expected_gap_messages = {
        f"{g.producer}:{g.scope}: {g.state}"
        + (f": {g.reason}" if (g.producer, g.scope) == ("behavior_model", "run") else "")
        for g in ref_assembly.gaps
    }
    if lead_doc["cwe_reference"].get("gap"):
        expected_gap_messages.add(
            f"cwe_reference: {lead_doc['cwe_reference']['gap']}; claim CWEs validate against the "
            f"{len(lead_doc['accepted_cwe_ids'])} rule/crosswalk CWE ids only"
        )
    units = hunt_doc["accounting"]["units"]
    assert units["done"] + units["failed"] + units["waiting"] == units["total"] and not units["complete"]
    expected_gap_messages.add(f"hunt_units_unfinished: 0 failed and {units['waiting']} waiting of {units['total']}: "
                              f"below_hunt_cutoff ({units['waiting']})")
    assert set(combined_gaps) == expected_gap_messages
    assert any(msg.startswith("lane_b_hunt:") for msg in hunt_out["gaps"])
    assert any(msg.startswith("lead_admission:") for msg in lead_out["gaps"])

    recorded = [g.reason for g in iter_instance_gaps(job_ctx.attempt_root)]
    assert Counter(recorded) == Counter(combined_gaps)


def test_concurrent_two_thread_lane_package_assembly_eliminates_race_and_runs_once(
    _pre_assembly_template, tmp_path: Path, monkeypatch
) -> None:
    job, job_ctx, _settings, outputs = _clone_case(_pre_assembly_template, tmp_path, attempt_id="attempt_0002")

    state_lock = threading.Lock()
    state = {
        "assemble_calls": 0,
        "publish_calls": 0,
        "active_assemble": 0,
        "max_active_assemble": 0,
        "active_publish": 0,
        "max_active_publish": 0,
    }

    def synchronized_assemble(*args, **kwargs):
        with state_lock:
            state["assemble_calls"] += 1
            state["active_assemble"] += 1
            state["max_active_assemble"] = max(state["max_active_assemble"], state["active_assemble"])
        try:
            time.sleep(0.03)
            return real_assemble_packages(*args, **kwargs)
        finally:
            with state_lock:
                state["active_assemble"] -= 1

    def synchronized_publish(*args, **kwargs):
        with state_lock:
            state["publish_calls"] += 1
            state["active_publish"] += 1
            state["max_active_publish"] = max(state["max_active_publish"], state["active_publish"])
        try:
            time.sleep(0.02)
            return real_publish_packages(*args, **kwargs)
        finally:
            with state_lock:
                state["active_publish"] -= 1

    monkeypatch.setattr(job_mod, "assemble_packages", synchronized_assemble)
    monkeypatch.setattr(job_mod, "publish_packages", synchronized_publish)

    barrier = threading.Barrier(2)

    def invoke(unit_id: str) -> dict[str, Any]:
        barrier.wait(timeout=5.0)
        return _run_unit(job, job_ctx, unit_id, dict(outputs), record_gaps=True)

    with ThreadPoolExecutor(max_workers=2) as pool:
        fut_lead = pool.submit(invoke, "packages.assemble_lead_packages")
        fut_hunt = pool.submit(invoke, "packages.assemble_hunt_packages")
        lead_out = fut_lead.result(timeout=9.0)
        hunt_out = fut_hunt.result(timeout=9.0)
    job_ctx.close_gap_streams()

    assert state["assemble_calls"] == 1
    assert state["publish_calls"] == 1
    assert state["max_active_assemble"] == 1
    assert state["max_active_publish"] == 1

    lead_doc = _read(job_ctx.run_root, lead_out["artifact"])
    hunt_doc = _read(job_ctx.run_root, hunt_out["artifact"])
    assert lead_doc["package_manifest"] == hunt_doc["package_manifest"]
    manifest_path = job_ctx.run_root / lead_doc["package_manifest"]["path"]
    verify_package_manifest(manifest_path, run_root=job_ctx.run_root)
    assert all(p["lane"] == "lead" for p in lead_doc["packages"]) and lead_doc["packages"]
    assert all(p["lane"] == "hunt" for p in hunt_doc["packages"]) and hunt_doc["packages"]
    assert set(lead_out["gaps"]).isdisjoint(hunt_out["gaps"])
    assert max(Counter(list(lead_out["gaps"]) + list(hunt_out["gaps"])).values()) == 1


def test_waiting_lane_builds_the_packages_when_the_building_lane_fails(
    _pre_assembly_template, tmp_path: Path, monkeypatch
) -> None:
    job, job_ctx, _settings, outputs = _clone_case(_pre_assembly_template, tmp_path, attempt_id="attempt_0005")
    building, other_lane_started, calls = threading.Event(), threading.Event(), []

    def first_build_fails(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            building.set()
            assert other_lane_started.wait(timeout=5.0)
            raise RuntimeError("simulated failure of the building lane")
        return real_assemble_packages(*args, **kwargs)

    monkeypatch.setattr(job_mod, "assemble_packages", first_build_fails)

    def waiting_lane() -> dict[str, Any]:
        assert building.wait(timeout=5.0)
        other_lane_started.set()
        return _run_unit(job, job_ctx, "packages.assemble_hunt_packages", dict(outputs))

    with ThreadPoolExecutor(max_workers=2) as pool:
        lead = pool.submit(_run_unit, job, job_ctx, "packages.assemble_lead_packages", dict(outputs))
        hunt = pool.submit(waiting_lane)
        with pytest.raises(RuntimeError, match="simulated failure of the building lane"):
            lead.result(timeout=9.0)
        assert hunt.result(timeout=9.0)["package_count"] >= 1
    assert len(calls) == 2


def test_waiting_lane_builds_the_packages_when_the_building_process_is_killed(
    _pre_assembly_template, tmp_path: Path, monkeypatch
) -> None:
    """The builder's lookup processes are stopped here, so that they outlive it: the lock must not stay with them."""
    job, job_ctx, _settings, outputs = _clone_case(_pre_assembly_template, tmp_path, attempt_id="attempt_0006")
    this_process, report = os.getpid(), tmp_path / "lookup-processes.json"

    def assemble(*args, behavior_core, **kwargs):
        if os.getpid() == this_process:
            return real_assemble_packages(*args, behavior_core=behavior_core, **kwargs)
        behavior_core.find(kind="symbol", limit=1)
        pids = [behavior_core.lookups._helper.pid, *(worker.pid for worker in behavior_core.lookups._workers)]
        atomic_json(report, pids)
        time.sleep(60)

    def open_files(pid: int) -> set[str]:
        return {os.readlink(link) for link in Path(f"/proc/{pid}/fd").iterdir()}

    monkeypatch.setattr(job_mod, "assemble_packages", assemble)
    builder = multiprocessing.get_context("fork").Process(
        target=_run_unit, args=(job, job_ctx, "packages.assemble_lead_packages", dict(outputs)))
    builder.start()
    pool = ThreadPoolExecutor(max_workers=1)
    lookup_processes: list[int] = []
    try:
        deadline = time.monotonic() + 8
        while not report.is_file():
            assert builder.is_alive() and time.monotonic() < deadline
            time.sleep(0.01)
        lookup_processes = json.loads(report.read_text(encoding="utf-8"))
        assert len(lookup_processes) == 2
        [lock] = job_ctx.run_root.rglob("build.lock")
        assert str(lock) in open_files(builder.pid)
        for pid in lookup_processes:
            os.kill(pid, signal.SIGSTOP)
        hunt = pool.submit(_run_unit, job, job_ctx, "packages.assemble_hunt_packages", dict(outputs))
        time.sleep(0.3)
        assert not hunt.done()
        os.kill(builder.pid, signal.SIGKILL)
        assert hunt.result(timeout=5.0)["package_count"] >= 1
        assert not any(str(lock) in open_files(pid) for pid in lookup_processes)
    finally:
        builder.kill()
        builder.join()
        for pid in reversed(lookup_processes):
            os.kill(pid, signal.SIGKILL)
        pool.shutdown()
    assert _run_unit(job, job_ctx, "packages.assemble_lead_packages", dict(outputs))["package_count"] >= 1


def test_hunt_packages_name_their_unit_context_and_readers_load_it_once(
    _pre_assembly_template, tmp_path: Path, monkeypatch
) -> None:
    job, job_ctx, _settings, outputs = _clone_case(_pre_assembly_template, tmp_path, attempt_id="attempt_0008")
    result = _run_unit(job, job_ctx, "packages.assemble_hunt_packages", dict(outputs))
    document = _read(job_ctx.run_root, result["artifact"])
    left_out = set(document["entities_left_out"])
    expected, units = {}, set()
    for row in document["packages"]:
        full = packages_mod.resolve_package_document(job_ctx.run_root / row["path"])
        expected[row["package_id"]] = tuple(sorted(set(full["retrieval"]["entity_ids"]) - left_out))
        units.add(row["unit_context"]["sha256"])
        assert len(row["entities"]) < len(expected[row["package_id"]])
    document["packages"] *= 2  # a unit with many leads has several packages

    read = []
    load = packages_mod.load_unit_context
    counted = lambda *args: (read.append(args[1]["sha256"]), load(*args))[1]  # noqa: E731
    monkeypatch.setattr(packages_mod, "load_unit_context", counted)
    monkeypatch.setattr(job_mod, "load_unit_context", counted)
    works = job_mod.package_works(job_ctx.run_root, document)
    assert {work.package_id: work.entities for work in works} == expected
    assert sorted(read) == sorted(units)
    read.clear()
    assert job_mod.package_entities(job_ctx.run_root, document) == expected
    assert sorted(read) == sorted(units)


def _bytes_held(value: Any) -> int:
    """Everything reachable from ``value`` except code, as a size."""
    seen: dict[int, Any] = {}
    waiting = [value]
    while waiting:
        item = waiting.pop()
        if id(item) in seen or isinstance(item, (type, ModuleType, FunctionType)):
            continue
        seen[id(item)] = item
        waiting.extend(gc.get_referents(item))
    return sum(map(sys.getsizeof, seen.values()))


def test_a_published_assembly_is_read_when_used_and_not_held(_pre_assembly_template, tmp_path: Path) -> None:
    job, job_ctx, _settings, outputs = _clone_case(_pre_assembly_template, tmp_path, attempt_id="attempt_0009")
    result = _run_unit(job, job_ctx, "packages.assemble_hunt_packages", dict(outputs))
    document = _read(job_ctx.run_root, result["artifact"])
    manifest_path = job_ctx.run_root / document["package_manifest"]["path"]

    assembly = job_mod._load_published_assembly(manifest_path, run_root=job_ctx.run_root)
    assert assembly.manifest == json.loads(manifest_path.read_bytes())
    assert [package.entry() for package in assembly.packages] == assembly.manifest["packages"]
    assert [context.entry() for context in assembly.unit_contexts] == assembly.manifest["unit_contexts"]
    for package in assembly.packages:
        path = manifest_path.parent / "packages" / f"{package.package_id}.json"
        assert package.resolved() == packages_mod.resolve_package_document(path)

    works = job_mod.package_works(job_ctx.run_root, document)
    before = _bytes_held(works)
    for work in works:
        assert packages_mod.loaded_document(work.document) == packages_mod.resolve_package_document(
            job_ctx.run_root / next(row["path"] for row in document["packages"] if row["package_id"] == work.package_id))
    cache = works[0].document._cache
    cache._documents.clear()
    cache._contexts._documents.clear()
    assert _bytes_held(works) <= before + 4096


def test_a_package_or_unit_context_changed_after_assembly_is_refused_when_used(
    _pre_assembly_template, tmp_path: Path
) -> None:
    job, job_ctx, _settings, outputs = _clone_case(_pre_assembly_template, tmp_path, attempt_id="attempt_0010")
    result = _run_unit(job, job_ctx, "packages.assemble_hunt_packages", dict(outputs))
    document = _read(job_ctx.run_root, result["artifact"])
    row = document["packages"][0]
    package = job_ctx.run_root / row["path"]
    context = package.parent.parent / row["unit_context"]["path"]
    for path in (package, context):
        [work] = job_mod.package_works(job_ctx.run_root, {**document, "packages": [row]})
        body = path.read_bytes()
        path.chmod(0o600)
        path.write_bytes(body + b" ")
        with pytest.raises(IntegrityError):
            packages_mod.loaded_document(work.document)
        path.write_bytes(body)
        assert packages_mod.loaded_document(work.document)["package_id"] == row["package_id"]


def test_reading_many_packages_keeps_only_the_last_few(tmp_path: Path) -> None:
    def stored(folder: str, document: dict[str, Any]) -> tuple[Path, str, int]:
        body = json.dumps(document).encode()
        sha256 = hashlib.sha256(body).hexdigest()
        path = tmp_path / folder / f"{sha256}.json"
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(body)
        return path, sha256, len(body)

    cache = packages_mod.PackageDocumentCache(limit=3)
    documents = []
    for index in range(12):
        path, sha256, _size = stored("packages", {"package_id": f"p{index}", "number": index})
        documents.append(packages_mod.PackageDocument(f"p{index}", path, sha256, None, cache))
    assert [document["number"] for document in documents] == list(range(12))
    assert [held["number"] for held in cache._documents.values()] == [9, 10, 11]
    assert [document["number"] for document in documents] == list(range(12))


def test_cross_instance_stamp_reuses_published_assembly_across_subprocesses(
    _pre_assembly_template, tmp_path: Path, monkeypatch
) -> None:
    job_hunt, job_ctx, _settings, outputs = _clone_case(_pre_assembly_template, tmp_path, attempt_id="attempt_0003")
    job_lead = build_job(infer=ScriptedInfer({"ids": _pre_assembly_template.ids}), repository_root=ROOT)

    counts = {"assemble": 0, "publish": 0}
    monkeypatch.setattr(
        job_mod,
        "assemble_packages",
        lambda *a, **kw: (counts.__setitem__("assemble", counts["assemble"] + 1) or real_assemble_packages(*a, **kw)),
    )
    monkeypatch.setattr(
        job_mod,
        "publish_packages",
        lambda *a, **kw: (counts.__setitem__("publish", counts["publish"] + 1) or real_publish_packages(*a, **kw)),
    )

    hunt_out = _run_unit(job_hunt, job_ctx, "packages.assemble_hunt_packages", outputs)
    lead_out = _run_unit(job_lead, job_ctx, "packages.assemble_lead_packages", outputs)

    assert counts["assemble"] == 1
    assert counts["publish"] == 1
    hunt_doc = _read(job_ctx.run_root, hunt_out["artifact"])
    lead_doc = _read(job_ctx.run_root, lead_out["artifact"])
    assert hunt_doc["package_manifest"] == lead_doc["package_manifest"]
    assert "excluded_leads" in lead_out and "sast_alert_accounting" in lead_out
    assert _read(job_ctx.run_root, lead_out["excluded_leads"])["counts"]["excluded"] >= 1


def test_first_call_exception_propagates_cleanly_without_poisoned_state_or_hang(
    _pre_assembly_template, tmp_path: Path, monkeypatch
) -> None:
    job, job_ctx, _settings, outputs = _clone_case(_pre_assembly_template, tmp_path, attempt_id="attempt_0004")

    call_lock = threading.Lock()
    state = {"calls": 0, "fail": True}

    def flaky_assemble(*args, **kwargs):
        with call_lock:
            state["calls"] += 1
            should_fail = state["fail"]
        if should_fail:
            time.sleep(0.02)
            raise RuntimeError("simulated transient assembly failure")
        return real_assemble_packages(*args, **kwargs)

    monkeypatch.setattr(job_mod, "assemble_packages", flaky_assemble)

    barrier = threading.Barrier(2)

    def race_fail(unit_id: str) -> None:
        barrier.wait(timeout=5.0)
        _run_unit(job, job_ctx, unit_id, dict(outputs))

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(race_fail, "packages.assemble_lead_packages")
        f2 = pool.submit(race_fail, "packages.assemble_hunt_packages")
        with pytest.raises(RuntimeError, match="simulated transient assembly failure"):
            f1.result(timeout=5.0)
        with pytest.raises(RuntimeError, match="simulated transient assembly failure"):
            f2.result(timeout=5.0)

    assert not (job_ctx.attempt_root / "package-assembly" / "stamp.json").exists()

    state["fail"] = False
    calls_before_retry = state["calls"]
    lead_out = _run_unit(job, job_ctx, "packages.assemble_lead_packages", dict(outputs))
    hunt_out = _run_unit(job, job_ctx, "packages.assemble_hunt_packages", dict(outputs))
    assert state["calls"] == calls_before_retry + 1
    assert lead_out["package_count"] >= 1
    assert hunt_out["package_count"] >= 1


def test_packages_above_the_byte_limit_are_counted_and_logged_by_both_lanes(
    _pre_assembly_template, tmp_path: Path
) -> None:
    job, job_ctx, settings, outputs = _clone_case(_pre_assembly_template, tmp_path, attempt_id="attempt_0007")
    settings = replace(settings, packages=replace(settings.packages, max_package_bytes=600))
    job_ctx = replace(job_ctx, config=replace(job_ctx.config, typed_settings=settings))
    lanes = {lane: _run_unit(job, job_ctx, f"packages.assemble_{lane}_packages", dict(outputs))
             for lane in ("lead", "hunt")}
    events = [json.loads(line) for line in (job_ctx.attempt_root / "events.jsonl").read_text("utf-8").splitlines()]
    for lane, result in lanes.items():
        rows = _read(job_ctx.run_root, result["artifact"])["packages"]
        assert result["packages_above_max_bytes"] == result["package_count"] == len(rows) >= 1
        logged = [event for event in events
                  if event["event"] == "INFERENCE_REVIEW_PACKAGE_ABOVE_MAX_BYTES" and event["lane"] == lane]
        assert {(row["package_id"], (job_ctx.run_root / row["path"]).stat().st_size) for row in rows} == {
            (event["package_id"], event["bytes"]) for event in logged}
        assert all(event["largest_part"] and 0 < event["largest_part_bytes"] < event["bytes"] for event in logged)
        producer = {"lead": "package_size", "hunt": "lane_b_hunt"}[lane]
        assert {f"{producer}:{event['partition_key']}: partial" for event in logged} <= set(result["gaps"])
