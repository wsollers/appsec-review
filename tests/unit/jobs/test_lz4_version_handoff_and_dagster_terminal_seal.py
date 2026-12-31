"""Focused unit regressions for Wave-21 Chunk 67:
1. Vendored nested headers (`third_party/<pkg>/lib/<pkg>.h`) with trailing comments and embedded
   sibling libraries (`xxhash`) propagate corroborated versions through curation, investigation,
   SPDX enrichment, dependency handoff normalization, and native advisory CPE-range lookup.
2. Unhandled exceptions in Dagster step ops atomically seal `attempt_<NNNN>/status.json` (`FAILED`,
   without creating `current`) and emit `JOB_FAILED` at most once so `monitor.py` reports `FAILED`
   with zero `missing_job_terminal` gaps.
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
import multiprocessing
from pathlib import Path
import sqlite3
import stat
import threading
from types import SimpleNamespace
from typing import Any

from dagster import DagsterRun
import pytest

from appsec_review.config import load_config
from appsec_review.jobs.job_dependency_intelligence.curation import curate_native_components
from appsec_review.jobs.job_dependency_intelligence.discovery import discover_native_dependencies
from appsec_review.jobs.job_dependency_intelligence.investigation import investigate_native_metadata
from appsec_review.jobs.job_dependency_intelligence.native_advisories import (
    LookupBounds,
    lookup as advisory_lookup,
    select_components,
)
from appsec_review.jobs.job_dependency_intelligence.native_inference_contracts import (
    CURATION_SCHEMA,
    METADATA_SCHEMA,
    PLAN_SCHEMA,
    NativeInferenceBounds,
)
from appsec_review.jobs.job_dependency_intelligence.native_sbom_contracts import (
    NativeBounds,
    SbomBounds,
)
from appsec_review.jobs.job_dependency_intelligence.resolution import normalize_dependencies
from appsec_review.jobs.job_dependency_intelligence.sbom import build_spdx
from appsec_review.observability import PipelineLog
from appsec_review.observability.monitor import poll_run
from appsec_review.observability.monitor_inputs import freeze_run_graph
from appsec_review.orchestration.dagster import adapter
from appsec_review.runtime import Job, JobRunner, TargetAccess, Unit
from appsec_review.runtime.artifacts import (
    INSTANCE_STATUS_SCHEMA,
    MAX_STATUS_JSON_BYTES,
    resolve_current_attempt,
    unit_step_dir,
)
from appsec_review.runtime.release import digest
from appsec_review.storage import atomic_json, canonical_json

SNAPSHOT = "b" * 64
DAGSTER_UUID = "22222222-3333-4444-8555-666666666666"
NATIVE_BOUNDS = NativeBounds(100, 100, 100, 262144, 8388608, 100, 1000, 100, 4096, 512)
INFERENCE_BOUNDS = NativeInferenceBounds()
SBOM_BOUNDS = SbomBounds(
    input_bytes=1048576,
    output_bytes=1048576,
    element_limit=1000,
    field_bytes=4096,
)


def _native_catalog(sources: dict[str, str]) -> tuple[list[dict[str, Any]], Any]:
    upstream = {"path": "data/catalog.json", "sha256": "1" * 64, "size_bytes": 64}
    encoded = {rel: text.encode("utf-8") for rel, text in sorted(sources.items())}
    files = [
        {
            "domain": "target",
            "root_id": "target",
            "path": rel,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "size_bytes": len(raw),
            "upstream": dict(upstream),
            "backing": None,
        }
        for rel, raw in sorted(encoded.items())
    ]
    return files, lambda rec, limit: encoded[rec["path"]][:limit]


@pytest.mark.parametrize("batch_candidates", [10, 1], ids=["single-batch", "split-batches"])
@pytest.mark.parametrize(
    ("pkg", "pkg_prefix", "embedded", "emb_prefix", "emb_version"),
    [
        ("lz4", "LZ4", "xxhash", "XXH", "0.6.5"),
        ("acmelib", "ACMELIB", "subhash", "SUBHASH", "2.1.0"),
    ],
    ids=["lz4-with-xxhash", "generic-pkg-with-sublib"],
)
def test_nested_vendored_header_with_overlapping_curation_propagates_version_to_handoff_and_advisories(
    batch_candidates: int,
    pkg: str,
    pkg_prefix: str,
    embedded: str,
    emb_prefix: str,
    emb_version: str,
) -> None:
    emb_major, emb_minor, emb_rel = emb_version.split(".")
    sources = {
        f"third_party/{pkg}/lib/LICENSE": f"BSD 2-Clause License for {pkg}\n",
        f"third_party/{pkg}/lib/{pkg}.c": f'#include "{pkg}.h"\nint {pkg}_init(void) {{ return 0; }}\n',
        f"third_party/{pkg}/lib/{pkg}.h": (
            f"#ifndef {pkg_prefix}_H_2983827168210\n"
            f"#define {pkg_prefix}_H_2983827168210\n"
            "/*------   Version   ------*/\n"
            f"#define {pkg_prefix}_VERSION_MAJOR    1    /* for breaking interface changes  */\n"
            f"#define {pkg_prefix}_VERSION_MINOR    9    /* for new (non-breaking) interface capabilities */\n"
            f"#define {pkg_prefix}_VERSION_RELEASE  3    /* for tweaks, bug-fixes, or development */\n"
            f"#define {pkg_prefix}_VERSION_NUMBER ({pkg_prefix}_VERSION_MAJOR *100*100 + {pkg_prefix}_VERSION_MINOR *100 + {pkg_prefix}_VERSION_RELEASE)\n"
            f"#define {pkg_prefix}_LIB_VERSION {pkg_prefix}_VERSION_MAJOR.{pkg_prefix}_VERSION_MINOR.{pkg_prefix}_VERSION_RELEASE\n"
            f"#define {pkg_prefix}_QUOTE(str) #str\n"
            f"#define {pkg_prefix}_EXPAND_AND_QUOTE(str) {pkg_prefix}_QUOTE(str)\n"
            f"#define {pkg_prefix}_VERSION_STRING {pkg_prefix}_EXPAND_AND_QUOTE({pkg_prefix}_LIB_VERSION)\n"
            "#endif\n"
        ),
        f"third_party/{pkg}/lib/{pkg}frame.c": f'#include "{pkg}frame.h"\n',
        f"third_party/{pkg}/lib/{pkg}frame.h": (
            f"#ifndef {pkg_prefix}F_H_09782039843\n"
            f"#define {pkg_prefix}F_H_09782039843\n"
            f"#define {pkg_prefix}F_VERSION 100    /* framing format version */\n"
            "#endif\n"
        ),
        f"third_party/{pkg}/lib/{pkg}hc.c": f'#include "{pkg}hc.h"\n',
        f"third_party/{pkg}/lib/{pkg}hc.h": f"#ifndef {pkg_prefix}_HC_H\n#define {pkg_prefix}_HC_H\n#endif\n",
        f"third_party/{pkg}/lib/{embedded}.c": f'#include "{embedded}.h"\n',
        f"third_party/{pkg}/lib/{embedded}.h": (
            f"#ifndef {emb_prefix}_H_5627135585666179\n"
            f"#define {emb_prefix}_H_5627135585666179\n"
            f"#define {emb_prefix}_VERSION_MAJOR    {emb_major}\n"
            f"#define {emb_prefix}_VERSION_MINOR    {emb_minor}\n"
            f"#define {emb_prefix}_VERSION_RELEASE  {emb_rel}\n"
            f"#define {emb_prefix}_VERSION_NUMBER  ({emb_prefix}_VERSION_MAJOR *100*100 + {emb_prefix}_VERSION_MINOR *100 + {emb_prefix}_VERSION_RELEASE)\n"
            "#endif\n"
        ),
    }
    files, reader = _native_catalog(sources)
    discovered = discover_native_dependencies(
        source_fingerprint=SNAPSHOT,
        files=files,
        invocations=[],
        artifacts=[],
        read_file=reader,
        bounds=NATIVE_BOUNDS,
    )
    disc_by_name = {c["native_name"]: c for c in discovered["candidates"]}
    assert set(disc_by_name) == {pkg, embedded}
    assert disc_by_name[pkg]["release"]["value"] == "1.9.3"
    assert disc_by_name[pkg]["identity"]["status"] == "conflicted"

    # Reproduce the exact 2026-12-16-0002 model curation shape where both libraries cite all
    # context_paths under third_party/<pkg>/lib/ (across one batch or split batches).
    def overlapping_curate(stage: str, payload: dict[str, Any]) -> dict[str, Any]:
        assert stage == "curate"
        cids = sorted(row["candidate_id"] for row in payload["candidates"])
        union_paths = sorted({p for row in payload["candidates"] for p in row["context_paths"]})
        libraries = sorted(
            [
                {
                    "name": pkg,
                    "kind": "library",
                    "candidate_ids": cids,
                    "supporting_paths": union_paths,
                    "basis": f"Dedicated third_party/{pkg} source and header layout.",
                },
                {
                    "name": embedded,
                    "kind": "library",
                    "candidate_ids": cids,
                    "supporting_paths": union_paths,
                    "basis": f"Embedded {embedded} implementation and header pair.",
                },
            ],
            key=lambda item: item["name"],
        )
        return {
            "schema": CURATION_SCHEMA,
            "input_records": payload["input_records"],
            "libraries": libraries,
            "sdk_groups": [],
            "rejected_candidate_ids": [],
            "uncertain_candidate_ids": [],
        }

    curated = curate_native_components(
        discovered,
        files,
        propose=overlapping_curate,
        bounds=replace(INFERENCE_BOUNDS, batch_candidates=batch_candidates),
    )
    curated_by_name = {c["native_name"]: c for c in curated["discovery"]["candidates"]}
    assert set(curated_by_name) == {pkg, embedded}
    assert curated_by_name[pkg]["identity"]["status"] == "inferred"
    assert curated_by_name[embedded]["identity"]["status"] == "inferred"
    pkg_paths = set(curated_by_name[pkg]["metadata"]["curation"]["supporting_paths"])
    emb_paths = set(curated_by_name[embedded]["metadata"]["curation"]["supporting_paths"])
    assert pkg_paths and emb_paths and pkg_paths.isdisjoint(emb_paths)
    assert f"third_party/{pkg}/lib/{pkg}.h" in pkg_paths
    assert f"third_party/{pkg}/lib/{embedded}.h" in emb_paths

    def minimal_investigate_propose(stage: str, payload: dict[str, Any]) -> dict[str, Any]:
        if stage == "plan":
            return {
                "schema": PLAN_SCHEMA,
                "candidate_id": payload["candidate_id"],
                "files": payload["available_files"][:1],
                "version_patterns": ["VERSION"],
            }
        return {"schema": METADATA_SCHEMA, "candidate_id": payload["candidate_id"], "claims": []}

    investigated = investigate_native_metadata(
        curated["discovery"],
        files,
        read_file=reader,
        propose=minimal_investigate_propose,
        bounds=INFERENCE_BOUNDS,
    )
    assert not any(g["kind"] == "ambiguous_root" for g in investigated["gaps"])
    inv_by_name = {c["native_name"]: c for c in investigated["discovery"]["candidates"]}
    assert inv_by_name[pkg]["release"]["status"] == "corroborated"
    assert inv_by_name[pkg]["release"]["value"] == "1.9.3"
    assert inv_by_name[pkg]["purl"] == f"pkg:generic/{pkg}@1.9.3"
    assert inv_by_name[embedded]["release"]["status"] == "corroborated"
    assert inv_by_name[embedded]["release"]["value"] == emb_version
    assert inv_by_name[embedded]["purl"] == f"pkg:generic/{embedded}@{emb_version}"

    spdx = build_spdx(
        source_fingerprint=SNAPSHOT,
        created="2026-12-16T00:00:00Z",
        baselines=[],
        discovery={**investigated["discovery"], "source_fingerprint": SNAPSHOT},
        input_identities=[],
        bounds=SBOM_BOUNDS,
    )
    spdx_by_name = {p["name"]: p for p in spdx["document"]["packages"]}
    assert spdx_by_name[pkg]["versionInfo"] == "1.9.3"
    assert spdx_by_name[embedded]["versionInfo"] == emb_version

    deps, norm_gaps = normalize_dependencies(
        [],
        [],
        investigated["discovery"]["candidates"],
        supported_hosts=("github.com",),
        max_dependencies=16,
    )
    assert norm_gaps == []
    deps_by_name = {d["name"]: d for d in deps}
    assert deps_by_name[pkg]["version"] == "1.9.3"
    assert deps_by_name[pkg]["version_kind"] == "corroborated"
    assert deps_by_name[embedded]["version"] == emb_version

    components, comp_gaps, lookup_gaps = select_components(deps, LookupBounds(16, 16, 16))
    assert comp_gaps == [] and lookup_gaps == []
    assert {(c.name, c.version) for c in components} == {(pkg, "1.9.3"), (embedded, emb_version)}

    with sqlite3.connect(":memory:") as db:
        db.row_factory = sqlite3.Row
        db.execute(
            "CREATE TABLE cve_range (cve_number TEXT, vendor TEXT, product TEXT, version TEXT, "
            "versionStartIncluding TEXT, versionStartExcluding TEXT, "
            "versionEndIncluding TEXT, versionEndExcluding TEXT, data_source TEXT)"
        )
        db.execute(
            "CREATE TABLE cve_severity (cve_number TEXT, severity TEXT, description TEXT, "
            "score REAL, cvss_version INTEGER, cvss_vector TEXT, data_source TEXT, last_modified TEXT)"
        )
        db.execute(
            "INSERT INTO cve_range VALUES (?, ?, ?, '', '', '', '', '1.9.4', 'NVD')",
            ("CVE-2021-3520", f"{pkg}_project", pkg),
        )
        db.execute(
            "INSERT INTO cve_severity VALUES ('CVE-2021-3520', 'CRITICAL', 'heap overflow', 9.8, 3, 'CVSS:3.1/AV:N', 'NVD', '2021-05-01')"
        )
        lookup_res = advisory_lookup(db, components, LookupBounds(16, 16, 16))
    assert lookup_res["match_count"] == 1
    assert lookup_res["matches"][0]["cve_id"] == "CVE-2021-3520"
    assert lookup_res["matches"][0]["component"] == f"{pkg}@1.9.3"
    assert lookup_res["matches"][0]["version"] == "1.9.3"


def test_curation_keeps_ambiguous_root_when_single_file_claims_two_components() -> None:
    files, reader = _native_catalog({"vendor/shared/README": "alpha 1.2.3\nbeta 2.0.0\n"})
    discovered = discover_native_dependencies(
        source_fingerprint=SNAPSHOT,
        files=files,
        invocations=[],
        artifacts=[],
        read_file=reader,
        bounds=NATIVE_BOUNDS,
    )

    def curate_shared(_stage: str, payload: dict[str, Any]) -> dict[str, Any]:
        cids = sorted(row["candidate_id"] for row in payload["candidates"])
        return {
            "schema": CURATION_SCHEMA,
            "input_records": payload["input_records"],
            "libraries": [
                {
                    "name": "alpha",
                    "kind": "library",
                    "candidate_ids": cids,
                    "supporting_paths": ["vendor/shared/README"],
                    "basis": "shared readme",
                },
                {
                    "name": "beta",
                    "kind": "library",
                    "candidate_ids": cids,
                    "supporting_paths": ["vendor/shared/README"],
                    "basis": "shared readme",
                },
            ],
            "sdk_groups": [],
            "rejected_candidate_ids": [],
            "uncertain_candidate_ids": [],
        }

    curated = curate_native_components(discovered, files, propose=curate_shared, bounds=INFERENCE_BOUNDS)
    investigated = investigate_native_metadata(
        curated["discovery"],
        files,
        read_file=reader,
        propose=lambda stage, payload: (
            {
                "schema": PLAN_SCHEMA,
                "candidate_id": payload["candidate_id"],
                "files": payload["available_files"],
                "version_patterns": [],
            }
            if stage == "plan"
            else {"schema": METADATA_SCHEMA, "candidate_id": payload["candidate_id"], "claims": []}
        ),
        bounds=INFERENCE_BOUNDS,
    )
    assert any(g["kind"] == "ambiguous_root" for g in investigated["gaps"])


def test_dagster_step_op_integrity_error_seals_failed_status_once_and_monitor_reports_failed(
    tmp_path: Path,
) -> None:
    from tests.test_repair_admission import fixture

    base_cfg, _, _ = fixture(tmp_path, ("job_report", "job_sibling"))
    with base_cfg.source_path.open("a", encoding="utf-8") as stream:
        stream.write(
            "\n[jobs.job_report.steps.load]\nworkers = 2\n"
            "[jobs.job_report.steps.load.tasks.accepted_gate]\nworkers = 1\n"
            "[jobs.job_report.steps.load.tasks.parallel_peer]\nworkers = 1\n"
            "[jobs.job_report.steps.publish]\nworkers = 1\n"
            "[jobs.job_report.steps.publish.tasks.final]\nworkers = 1\n"
            "[jobs.job_sibling.steps.work]\nworkers = 1\n"
            "[jobs.job_sibling.steps.work.tasks.only]\nworkers = 1\n"
        )
    config = load_config(base_cfg.source_path)

    # Each step runs in a forked child where the platform can fork, and a thread barrier ends at the process.
    barrier = (multiprocessing.get_context("fork") if "fork" in multiprocessing.get_all_start_methods()
               else threading).Barrier(2)

    def raise_concurrent_integrity_error(_unit: Any) -> dict[str, Any]:
        barrier.wait(timeout=5)
        raise sqlite3.IntegrityError("UNIQUE constraint failed: publication_gate.id")

    def forbidden_publish(_unit: Any) -> dict[str, Any]:
        pytest.fail("downstream unit or finalize ran after step IntegrityError")

    job_report = Job(
        "job_report",
        "report",
        lambda _: {},
        units=(
            Unit("load.accepted_gate", raise_concurrent_integrity_error),
            Unit("load.parallel_peer", raise_concurrent_integrity_error),
            Unit("publish.final", forbidden_publish, ("load.accepted_gate", "load.parallel_peer")),
        ),
        target_access=TargetAccess.NONE,
    )
    job_sibling = Job(
        "job_sibling",
        "sibling",
        lambda _: {},
        units=(Unit("work.only", lambda _: {"terminal_status": "SUCCEEDED"}),),
        target_access=TargetAccess.NONE,
    )

    dagster_job = adapter._build_dagster_graph(
        "wave1_review",
        (job_report, job_sibling),
        config,
        JobRunner,
        job_dependencies={"job_report": (), "job_sibling": ()},
    )
    dagster_run = DagsterRun(job_name="wave1_review", run_id=DAGSTER_UUID, tags={})
    run_tags: dict[str, str] = {}
    instance_stub = SimpleNamespace(
        add_run_tags=lambda _rid, updates: run_tags.update(updates),
    )

    def _op_ctx(node_name: str) -> tuple[Any, Any]:
        op_def = dagster_job.graph.node_named(node_name).definition
        ctx = SimpleNamespace(
            run_id=DAGSTER_UUID,
            dagster_run=dagster_run,
            job_def=dagster_job,
            op=op_def,
            instance=instance_stub,
            add_output_metadata=lambda _meta: None,
        )
        return op_def.compute_fn.decorated_fn, ctx

    # 1. Allocate job_report attempt via its real compiled Dagster begin op.
    report_begin_fn, report_begin_ctx = _op_ctx("report__begin")
    report_claim = report_begin_fn(report_begin_ctx)
    run_id = str(report_claim["run_id"])
    run_root = config.runtime.runs_dir / run_id
    dagster_run = dagster_run.with_tags({**run_tags})

    # 2. Execute both sibling step ops concurrently; both raise sqlite3.IntegrityError,
    #    and Dagster skips report__publish__final and report__finalize.
    caught: list[BaseException] = []
    caught_lock = threading.Lock()

    def _run_step(node_name: str) -> None:
        fn, ctx = _op_ctx(node_name)
        try:
            fn(ctx, claim=report_claim)
        except sqlite3.IntegrityError as exc:
            with caught_lock:
                caught.append(exc)

    threads = [
        threading.Thread(target=_run_step, args=("report__load__accepted_gate",)),
        threading.Thread(target=_run_step, args=("report__load__parallel_peer",)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=20)
    assert len(caught) == 2

    # 3. Execute sibling job to completion while job_report has already crashed.
    sib_begin_fn, sib_begin_ctx = _op_ctx("sibling__begin")
    sib_claim = sib_begin_fn(sib_begin_ctx)
    sib_work_fn, sib_work_ctx = _op_ctx("sibling__work__only")
    sib_work_fn(sib_work_ctx, claim=sib_claim)
    sib_fin_fn, sib_fin_ctx = _op_ctx("sibling__finalize")
    sib_fin_fn(sib_fin_ctx, claim=sib_claim)

    attempt = run_root / "jobs" / "job_report" / "default" / "attempt_0001"
    status_path = attempt / "status.json"
    assert status_path.is_file()
    assert status_path.stat().st_size < MAX_STATUS_JSON_BYTES
    assert (stat.S_IMODE(status_path.lstat().st_mode) & 0o222) == 0
    status_doc = json.loads(status_path.read_text(encoding="utf-8"))
    assert status_doc["schema"] == INSTANCE_STATUS_SCHEMA
    assert status_doc["terminal_status"] == "FAILED"
    assert status_doc["retry_required"] is True
    assert status_doc["error"]["type"] == "IntegrityError"
    assert resolve_current_attempt(run_root, "job_report", "default") is None
    assert not (unit_step_dir(attempt, "publish.final") / "status.json").exists()

    records, _ = PipelineLog(run_root).read()
    assert (
        sum(
            rec["event_type"] == "JOB_FAILED"
            and rec["job_id"] == "job_report"
            and rec["attempt_id"] == "attempt_0001"
            for rec in records
        )
        == 1
    )

    # Mid-run monitor poll (before GRAPH_FAILED/RUN_COMPLETED): crashed job is already FAILED, not RUNNING.
    mid_report = poll_run(run_root, dagster_run_id=DAGSTER_UUID)
    assert mid_report["state"]["jobs"]["by_status"] == {"FAILED": 1, "SUCCEEDED": 1}
    assert mid_report["state"]["instances"]["by_status"] == {"FAILED": 1, "SUCCEEDED": 1}
    assert mid_report["state"]["instances"]["active_attempts"] == []

    # Terminal monitor poll (after GRAPH_FAILED + RUN_COMPLETED): 0 missing_job_terminal gaps.
    log = PipelineLog(run_root)
    for event_name in ("GRAPH_FAILED", "RUN_COMPLETED"):
        log.write(
            event_name,
            run_id=run_id,
            trigger="manual",
            orchestrator="dagster",
            details={"dagster_run_id": DAGSTER_UUID, "completion_status": "FAILED"},
        )
    final_report = poll_run(run_root, dagster_run_id=DAGSTER_UUID)
    assert final_report["state"]["status"] == "FAILED"
    assert final_report["state"]["terminal_confirmed"] is True
    assert final_report["state"]["jobs"]["by_status"] == {"FAILED": 1, "SUCCEEDED": 1}
    assert "UNCONFIRMED" not in final_report["state"]["jobs"]["by_status"]
    assert final_report["state"]["gaps"].get("missing_job_terminal", 0) == 0


def test_monitor_historical_task_failed_on_failed_run_has_zero_missing_job_terminal(
    tmp_path: Path,
) -> None:
    run_root = tmp_path / "2026-12-15-0001"
    run_root.mkdir()
    cfg = {
        "jobs": {
            job_id: {"settings": {"enabled": True, "model": "m", "provider": "p"}}
            for job_id in ("job_crashed", "job_quiet")
        }
    }
    cfg_bytes = canonical_json(cfg)
    cfg_sha = hashlib.sha256(cfg_bytes).hexdigest()
    cfg_dir = run_root / "data" / "configuration"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "resolved.json").write_bytes(cfg_bytes)
    atomic_json(
        cfg_dir / "manifest.json",
        {
            "schema": "appsec-review/run-configuration/2",
            "resolved_sha256": cfg_sha,
            "selection": {"profile": "fixture"},
        },
    )
    rel = {
        "schema": "appsec-review/implementation-release/1",
        "dependency_manifest": "a" * 64,
        "files": {},
        "jobs": {
            j: {"implementation": "b" * 64, "validation": "c" * 64}
            for j in ("job_crashed", "job_quiet")
        },
        "scripts_sha256": "d" * 64,
        "environment_requirements": [],
    }
    rel["sha256"] = digest(rel)
    rel_bytes = canonical_json(rel)
    (cfg_dir / "release.json").write_bytes(rel_bytes)
    atomic_json(
        run_root / "data" / "recovery" / "current.json",
        {
            "schema": "appsec-review/implementation-binding/1",
            "release_sha256": rel["sha256"],
            "release": {"path": "data/configuration/release.json", "sha256": hashlib.sha256(rel_bytes).hexdigest()},
        },
    )
    log = PipelineLog(run_root)
    log.write("RUN_STARTED", run_id=run_root.name, orchestrator="dagster", details={"dagster_run_id": DAGSTER_UUID})
    graph_ref = freeze_run_graph(
        run_root,
        {"job_crashed": [], "job_quiet": []},
        config_sha256=cfg_sha,
        dagster_run_id=DAGSTER_UUID,
        profile="fixture",
        source_sha256=rel["sha256"],
    )
    log.write(
        "GRAPH_STARTED",
        run_id=run_root.name,
        orchestrator="dagster",
        details={"dagster_run_id": DAGSTER_UUID, "graph_reference": graph_ref},
    )
    # Historical pre-fix job with explicit TASK_FAILED but skipped finalize (no JOB_FAILED):
    log.write(
        "JOB_STARTED",
        run_id=run_root.name,
        job_id="job_crashed",
        attempt_id="attempt_0001",
        orchestrator="dagster",
        details={"dagster_run_id": DAGSTER_UUID},
    )
    log.write(
        "TASK_STARTED",
        run_id=run_root.name,
        job_id="job_crashed",
        attempt_id="attempt_0001",
        step_id="load",
        task_id="accepted_gate",
        orchestrator="dagster",
        details={"dagster_run_id": DAGSTER_UUID, "unit_id": "load.accepted_gate"},
    )
    log.write(
        "TASK_FAILED",
        run_id=run_root.name,
        job_id="job_crashed",
        attempt_id="attempt_0001",
        step_id="load",
        task_id="accepted_gate",
        level="ERROR",
        orchestrator="dagster",
        details={"dagster_run_id": DAGSTER_UUID, "unit_id": "load.accepted_gate", "error_type": "IntegrityError"},
    )
    # Genuinely silent job (no TASK_FAILED, no JOB_FAILED) must STILL flag missing_job_terminal:
    log.write(
        "JOB_STARTED",
        run_id=run_root.name,
        job_id="job_quiet",
        attempt_id="attempt_0001",
        orchestrator="dagster",
        details={"dagster_run_id": DAGSTER_UUID},
    )
    log.write(
        "GRAPH_FAILED",
        run_id=run_root.name,
        orchestrator="dagster",
        details={"dagster_run_id": DAGSTER_UUID, "completion_status": "FAILED"},
    )
    report = poll_run(run_root, dagster_run_id=DAGSTER_UUID)
    assert report["state"]["status"] == "FAILED"
    assert report["state"]["jobs"]["by_status"] == {"FAILED": 1, "UNCONFIRMED": 1}
    assert report["state"]["gaps"] == {"missing_job_terminal": 1}
