"""Focused unit regressions for Wave-22 Chunk 70:
1. Parallel LLM batch execution in ``job_dependency_intelligence`` (``curation.py`` and
   ``investigation.py``) with isolated ``unit-.../<req_sha>/attempt-000001`` directories,
   thread-safe budget accounting, and canonical ``0..N-1`` main-thread reassembly preserving
   byte-identical outputs and shared-locality ``lz4``/``xxhash`` reconciliation.
2. Dynamic cross-lane capacity reclaim between ``lead_review.teams`` and ``hunt_review.teams``
   (via both in-memory ``threading.Event`` and atomic ``<attempt_root>/lane_<lane>_completed.json``
   markers) expanding active team/stage capacity up to ``min(2 * review_teams, 12)`` without
   altering deterministic routing, ``cell_fingerprint``, or canonical ledger outputs.
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import shutil
import threading
import time
from typing import Any

import pytest

from appsec_review.config.inference_review import (
    InferenceSecurityReviewSettings,
    parse_inference_review_settings,
)
from appsec_review.guidance import load_persona_covers, load_registry
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.jobs.job_dependency_intelligence.curation import curate_native_components
from appsec_review.jobs.job_dependency_intelligence.discovery import discover_native_dependencies
from appsec_review.jobs.job_dependency_intelligence.investigation import investigate_native_metadata
from appsec_review.jobs.job_dependency_intelligence.native_inference_contracts import (
    CURATION_SCHEMA,
    METADATA_SCHEMA,
    PLAN_SCHEMA,
    NativeInferenceBounds,
)
from appsec_review.jobs.job_dependency_intelligence.native_inference_runtime import NativeProposer
from appsec_review.jobs.job_dependency_intelligence.native_sbom_contracts import (
    NativeBounds,
    SbomBounds,
)
from appsec_review.jobs.job_dependency_intelligence.resolution import normalize_dependencies
from appsec_review.jobs.job_dependency_intelligence.sbom import build_spdx
from appsec_review.jobs.job_inference_security_review import teams as teams_module
from appsec_review.jobs.job_inference_security_review.job import _taxonomy
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_inference_security_review.teams import (
    LANE_COMPLETED_SCHEMA,
    CrossLaneTeamSemaphore,
    OpenTeamSemaphore,
    PackageWork,
    ReviewContext,
    boosted_review_teams,
    lane_completed_marker_path,
    run_lane,
    team_semaphore_for_run,
    write_lane_completed_marker,
)
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RetrievalCore,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.review.budget import JobBudget
from appsec_review.review.models import Lane, Role
from appsec_review.review.teams import TeamUnavailable
from appsec_review.storage import canonical_json, file_sha256
from tests.config_support import toml_document

REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "c" * 64
TURN_SCHEMA = "appsec-review/worker-turn/1"
NATIVE_BOUNDS = NativeBounds(100, 100, 100, 262144, 8388608, 100, 1000, 100, 4096, 512)
SBOM_BOUNDS = SbomBounds(
    input_bytes=1048576,
    output_bytes=1048576,
    element_limit=1000,
    field_bytes=4096,
)
MODEL_CFG = {
    "enabled": True,
    "provider": "copilot-sdk",
    "model": "gpt-6.3-astra",
    "reasoning": "medium",
    "max_input_tokens": 100000,
    "max_output_tokens": 8192,
    "timeout_seconds": 30,
    "retries": 0,
}


@pytest.fixture(autouse=True)
def _fast_unit_fsync(monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    monkeypatch.setattr(os, "fsync", lambda _fd: None)


def _four_component_native_catalog() -> tuple[dict[str, bytes], list[dict[str, Any]], Any]:
    raw_texts = {
        "third_party/lz4/lib/LICENSE": "BSD 2-Clause License for lz4\n",
        "third_party/lz4/lib/lz4.c": '#include "lz4.h"\nint lz4_init(void) { return 0; }\n',
        "third_party/lz4/lib/lz4.h": (
            "#ifndef LZ4_H_2983827168210\n"
            "#define LZ4_H_2983827168210\n"
            "#define LZ4_VERSION_MAJOR    1\n"
            "#define LZ4_VERSION_MINOR    9\n"
            "#define LZ4_VERSION_RELEASE  3\n"
            "#endif\n"
        ),
        "third_party/lz4/lib/xxhash.c": '#include "xxhash.h"\n',
        "third_party/lz4/lib/xxhash.h": (
            "#ifndef XXH_H_5627135585666179\n"
            "#define XXH_H_5627135585666179\n"
            "#define XXH_VERSION_MAJOR    0\n"
            "#define XXH_VERSION_MINOR    6\n"
            "#define XXH_VERSION_RELEASE  5\n"
            "#endif\n"
        ),
        "third_party/zlib/zlib.h": (
            "#ifndef ZLIB_H\n"
            "#define ZLIB_H\n"
            '#define ZLIB_VERSION "1.3.1"\n'
            "#endif\n"
        ),
        "third_party/zstd/zstd.h": (
            "#ifndef ZSTD_H\n"
            "#define ZSTD_H\n"
            "#define ZSTD_VERSION_MAJOR    1\n"
            "#define ZSTD_VERSION_MINOR    5\n"
            "#define ZSTD_VERSION_RELEASE  5\n"
            "#endif\n"
        ),
    }
    encoded = {rel: txt.encode("utf-8") for rel, txt in sorted(raw_texts.items())}
    upstream = {"path": "data/catalog.json", "sha256": "1" * 64, "size_bytes": 64}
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
    return encoded, files, lambda rec, limit: encoded[rec["path"]][:limit]


def test_curation_and_investigation_parallel_batches_reverse_jitter_byte_identical(
    tmp_path: Path,
) -> None:
    _encoded, files, reader = _four_component_native_catalog()
    discovered = discover_native_dependencies(
        source_fingerprint=SNAPSHOT,
        files=files,
        invocations=[],
        artifacts=[],
        read_file=reader,
        bounds=NATIVE_BOUNDS,
    )
    sorted_cand_ids = sorted(c["candidate_id"] for c in discovered["candidates"])
    assert len(sorted_cand_ids) == 4
    cand_order_rank = {cid: idx for idx, cid in enumerate(sorted_cand_ids)}
    bounds = replace(NativeInferenceBounds(), batch_candidates=1)
    name_order_rank = {"lz4": 0, "xxhash": 1, "zlib": 2, "zstd": 3}

    def _make_infer(apply_latency: bool):
        lock = threading.Lock()
        state = {"active": 0, "max_concurrent": 0, "calls": 0}

        def _sleep_reverse(order_idx: int, base: float, *, jitter_step: float = 0.008) -> None:
            if apply_latency:
                time.sleep(base + (3 - (order_idx % 4)) * jitter_step)

        def infer_fn(req, *, timeout_seconds: int | None = None) -> ModelResult:
            assert timeout_seconds is not None and timeout_seconds > 0
            stage = req.summary["stage"]
            payload = req.summary["payload"]
            with lock:
                state["active"] += 1
                state["calls"] += 1
                state["max_concurrent"] = max(state["max_concurrent"], state["active"])
            try:
                if stage == "curate":
                    row = payload["candidates"][0]
                    cid = row["candidate_id"]
                    _sleep_reverse(cand_order_rank[cid], 0.12)
                    if row["package_root"] == "third_party/lz4/lib":
                        libraries = [
                            {
                                "name": "lz4",
                                "kind": "library",
                                "candidate_ids": [cid],
                                "supporting_paths": sorted(row["context_paths"]),
                                "basis": "Dedicated third_party/lz4 layout.",
                            },
                            {
                                "name": "xxhash",
                                "kind": "library",
                                "candidate_ids": [cid],
                                "supporting_paths": sorted(row["context_paths"]),
                                "basis": "Embedded xxhash implementation.",
                            },
                        ]
                    else:
                        libraries = [
                            {
                                "name": row["native_name"],
                                "kind": "library",
                                "candidate_ids": [cid],
                                "supporting_paths": sorted(row["context_paths"]),
                                "basis": f"Dedicated {row['native_name']} header.",
                            }
                        ]
                    proposal = {
                        "schema": CURATION_SCHEMA,
                        "input_records": payload["input_records"],
                        "libraries": sorted(libraries, key=lambda item: item["name"]),
                        "sdk_groups": [],
                        "rejected_candidate_ids": [],
                        "uncertain_candidate_ids": [],
                    }
                elif stage == "plan":
                    cname = payload["candidate"]["name"]
                    _sleep_reverse(name_order_rank.get(cname, 0), 0.06, jitter_step=0.004)
                    selected = [
                        p for p in payload["available_files"] if p.endswith(f"/{cname}.h")
                    ] or payload["available_files"][:1]
                    proposal = {
                        "schema": PLAN_SCHEMA,
                        "candidate_id": payload["candidate_id"],
                        "files": selected,
                        "version_patterns": ["VERSION"],
                    }
                else:
                    assert stage == "metadata"
                    cname = payload["candidate"]["name"]
                    _sleep_reverse(name_order_rank.get(cname, 0), 0.06, jitter_step=0.004)
                    f0 = payload["files"][0]
                    lines = {r["line"]: r["text"] for r in f0["lines"]}
                    if cname == "zlib":
                        ln = next(k for k, v in lines.items() if "ZLIB_VERSION" in v)
                        claims = [{"field": "version", "value": "1.3.1", "citations": [
                            {"path": f0["path"], "start_line": ln, "end_line": ln, "quote": lines[ln]}
                        ]}]
                    else:
                        prefix = {"lz4": "LZ4", "xxhash": "XXH", "zstd": "ZSTD"}[cname]
                        ver = {"lz4": "1.9.3", "xxhash": "0.6.5", "zstd": "1.5.5"}[cname]
                        maj = next(k for k, v in lines.items() if f"{prefix}_VERSION_MAJOR" in v)
                        rel = next(k for k, v in lines.items() if f"{prefix}_VERSION_RELEASE" in v)
                        quote = "".join(lines[i] for i in range(maj, rel + 1))
                        claims = [{"field": "version", "value": ver, "citations": [
                            {"path": f0["path"], "start_line": maj, "end_line": rel, "quote": quote}
                        ]}]
                    proposal = {"schema": METADATA_SCHEMA, "candidate_id": payload["candidate_id"], "claims": claims}
                return ModelResult(
                    proposal=proposal, input_tokens=40, output_tokens=20, cache_tokens=0,
                    raw_response=json.dumps(proposal),
                )
            finally:
                with lock:
                    state["active"] -= 1

        return infer_fn, state

    import appsec_review.inference._copilot_worker  # noqa: F401

    ser_run_root = tmp_path / "run_serial"
    ser_cur_infer, ser_cur_state = _make_infer(apply_latency=False)
    ser_cur_proposer = NativeProposer(
        repository_root=REPO_ROOT, run_root=ser_run_root, model=MODEL_CFG,
        infer=ser_cur_infer, bounds=bounds, unit_id="resolution.curate_components",
    )
    curated_ser = curate_native_components(
        discovered, files, propose=ser_cur_proposer, bounds=bounds, max_workers=1
    )
    assert ser_cur_state["max_concurrent"] == 1

    ser_inv_infer, ser_inv_state = _make_infer(apply_latency=False)
    ser_inv_proposer = NativeProposer(
        repository_root=REPO_ROOT, run_root=ser_run_root, model=MODEL_CFG,
        infer=ser_inv_infer, bounds=bounds, unit_id="resolution.investigate_components",
    )
    investigated_ser = investigate_native_metadata(
        curated_ser["discovery"], files, read_file=reader,
        propose=ser_inv_proposer, bounds=bounds, max_workers=1,
    )
    assert ser_inv_state["max_concurrent"] == 1

    par_run_root = tmp_path / "run_parallel"
    par_cur_infer, par_cur_state = _make_infer(apply_latency=True)
    par_cur_proposer = NativeProposer(
        repository_root=REPO_ROOT, run_root=par_run_root, model=MODEL_CFG,
        infer=par_cur_infer, bounds=bounds, unit_id="resolution.curate_components",
    )
    par_cur_proposer._bundles = dict(ser_cur_proposer._bundles)
    t0 = time.monotonic()
    curated_par = curate_native_components(
        discovered, files, propose=par_cur_proposer, bounds=bounds, max_workers=4
    )
    cur_elapsed = time.monotonic() - t0
    assert par_cur_state["calls"] == 4
    assert par_cur_state["max_concurrent"] >= 2
    assert cur_elapsed < 0.35, f"expected parallel curation <0.35s, got {cur_elapsed:.3f}s"

    cur_attempt_dirs = {
        Path(ref["path"]).parent.as_posix()
        for ref in par_cur_proposer.artifacts
        if Path(ref["path"]).name == "attempt.json"
    }
    assert len(cur_attempt_dirs) == 4
    assert all("/unit-" in d and d.endswith("/attempt-000001") for d in cur_attempt_dirs)

    par_inv_infer, par_inv_state = _make_infer(apply_latency=True)
    par_inv_proposer = NativeProposer(
        repository_root=REPO_ROOT, run_root=par_run_root, model=MODEL_CFG,
        infer=par_inv_infer, bounds=bounds, unit_id="resolution.investigate_components",
    )
    par_inv_proposer._bundles = dict(ser_inv_proposer._bundles)
    t1 = time.monotonic()
    investigated_par = investigate_native_metadata(
        curated_par["discovery"], files, read_file=reader,
        propose=par_inv_proposer, bounds=bounds, max_workers=4,
    )
    inv_elapsed = time.monotonic() - t1
    assert par_inv_state["calls"] == 8
    assert par_inv_state["max_concurrent"] >= 2
    assert inv_elapsed < 0.35, f"expected parallel investigation <0.35s, got {inv_elapsed:.3f}s"

    inv_attempt_dirs = {
        Path(ref["path"]).parent.as_posix()
        for ref in par_inv_proposer.artifacts
        if Path(ref["path"]).name == "attempt.json"
    }
    assert len(inv_attempt_dirs) == 8
    assert all("/unit-" in d and d.endswith("/attempt-000001") for d in inv_attempt_dirs)



    assert canonical_json(curated_par) == canonical_json(curated_ser)
    assert canonical_json(investigated_par) == canonical_json(investigated_ser)
    assert par_cur_proposer.metrics == ser_cur_proposer.metrics
    assert par_cur_proposer.guidance_hashes == ser_cur_proposer.guidance_hashes
    assert [a["path"] for a in par_cur_proposer.artifacts] == [a["path"] for a in ser_cur_proposer.artifacts]
    assert par_inv_proposer.metrics == ser_inv_proposer.metrics
    assert par_inv_proposer.guidance_hashes == ser_inv_proposer.guidance_hashes
    assert [a["path"] for a in par_inv_proposer.artifacts] == [a["path"] for a in ser_inv_proposer.artifacts]

    inv_by_name = {c["native_name"]: c for c in investigated_par["discovery"]["candidates"]}
    assert {k: v["release"]["value"] for k, v in inv_by_name.items()} == {
        "lz4": "1.9.3", "xxhash": "0.6.5", "zlib": "1.3.1", "zstd": "1.5.5",
    }
    lz4_paths = set(inv_by_name["lz4"]["metadata"]["curation"]["supporting_paths"])
    xxh_paths = set(inv_by_name["xxhash"]["metadata"]["curation"]["supporting_paths"])
    assert lz4_paths.isdisjoint(xxh_paths)
    assert "third_party/lz4/lib/lz4.h" in lz4_paths
    assert "third_party/lz4/lib/xxhash.h" in xxh_paths

    spdx_par = build_spdx(
        source_fingerprint=SNAPSHOT, created="2026-12-16T00:00:00Z", baselines=[],
        discovery={**investigated_par["discovery"], "source_fingerprint": SNAPSHOT},
        input_identities=[], bounds=SBOM_BOUNDS,
    )
    spdx_ser = build_spdx(
        source_fingerprint=SNAPSHOT, created="2026-12-16T00:00:00Z", baselines=[],
        discovery={**investigated_ser["discovery"], "source_fingerprint": SNAPSHOT},
        input_identities=[], bounds=SBOM_BOUNDS,
    )
    assert canonical_json(spdx_par) == canonical_json(spdx_ser)

    deps_par, gaps_par = normalize_dependencies(
        [], [], investigated_par["discovery"]["candidates"], supported_hosts=("github.com",), max_dependencies=16
    )
    deps_ser, gaps_ser = normalize_dependencies(
        [], [], investigated_ser["discovery"]["candidates"], supported_hosts=("github.com",), max_dependencies=16
    )
    assert gaps_par == gaps_ser == []
    assert canonical_json(deps_par) == canonical_json(deps_ser)


@pytest.mark.parametrize("signal_mode", ["in_memory_event", "atomic_disk_marker"])
def test_cross_lane_semaphore_reclaims_five_slots_for_seven_review_teams(
    tmp_path: Path, signal_mode: str
) -> None:
    assert boosted_review_teams(7) == 8
    assert boosted_review_teams(3) == 6
    assert boosted_review_teams(14) == 8

    run_root = tmp_path / "run"
    attempt_root = run_root / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    shared_events = {Lane.LEAD: threading.Event(), Lane.HUNT: threading.Event()}

    lead_sem = CrossLaneTeamSemaphore.for_run(
        run_root,
        7,
        attempt_root=attempt_root,
        lane_events=shared_events if signal_mode == "in_memory_event" else None,
        poll_seconds=0.01,
    )
    hunt_sem = CrossLaneTeamSemaphore.for_run(
        run_root,
        7,
        attempt_root=attempt_root,
        lane_events=shared_events if signal_mode == "in_memory_event" else None,
        poll_seconds=0.01,
    )

    assert hunt_sem.effective_slots(Lane.HUNT) == 4
    held_contexts = []
    try:
        for _ in range(4):
            cm = hunt_sem.acquire(Lane.HUNT, wait_seconds=0.2)
            slot_obj = cm.__enter__()
            held_contexts.append(cm)
            assert 4 <= slot_obj.slot < 8

        with pytest.raises(TeamUnavailable):
            with hunt_sem.acquire(Lane.HUNT, wait_seconds=0.03):
                pass

        acquired_extra_slots: list[int] = []
        extra_lock = threading.Lock()
        ready_waiting = threading.Barrier(5)
        release_extras = threading.Event()

        def _acquire_reclaimed() -> None:
            ready_waiting.wait(timeout=5.0)
            with hunt_sem.acquire(Lane.HUNT, wait_seconds=2.0) as team_slot:
                with extra_lock:
                    acquired_extra_slots.append(team_slot.slot)
                release_extras.wait(timeout=5.0)

        threads = [threading.Thread(target=_acquire_reclaimed) for _ in range(4)]
        for t in threads:
            t.start()
        ready_waiting.wait(timeout=5.0)
        time.sleep(0.02)
        with extra_lock:
            assert acquired_extra_slots == []

        if signal_mode == "in_memory_event":
            lead_sem.mark_lane_completed(Lane.LEAD, write_marker=False)
        else:
            marker = write_lane_completed_marker(attempt_root, Lane.LEAD)
            assert marker == lane_completed_marker_path(attempt_root, Lane.LEAD)
            assert marker.name == "lane_lead_completed.json"
            doc = json.loads(marker.read_text(encoding="utf-8"))
            assert doc["schema"] == LANE_COMPLETED_SCHEMA
            assert doc["lane"] == "lead"
            assert not [p for p in attempt_root.iterdir() if ".tmp-" in p.name]

        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            with extra_lock:
                if len(acquired_extra_slots) == 4:
                    break
            time.sleep(0.01)

        with extra_lock:
            assert sorted(acquired_extra_slots) == [0, 1, 2, 3]
        assert hunt_sem.effective_slots(Lane.HUNT) == 8

        with pytest.raises(TeamUnavailable):
            with hunt_sem.acquire(Lane.HUNT, wait_seconds=0.03):
                pass

        release_extras.set()
        for t in threads:
            t.join(timeout=5.0)
    finally:
        for cm in reversed(held_contexts):
            cm.__exit__(None, None, None)


def test_two_waiters_that_first_see_the_sibling_marker_together_do_not_block_each_other(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    attempt_root = tmp_path / "attempt_0001"
    sem = CrossLaneTeamSemaphore(tmp_path / "teams", 1, attempt_root=attempt_root)
    write_lane_completed_marker(attempt_root, Lane.LEAD)
    both_hold_their_lock = threading.Barrier(2)
    on_disk = teams_module.is_lane_completed_on_disk

    def _read_marker(root: Path | None, lane: Lane | str) -> bool:
        both_hold_their_lock.wait(timeout=5)
        return on_disk(root, lane)

    monkeypatch.setattr(teams_module, "is_lane_completed_on_disk", _read_marker)

    def _boosted() -> bool:
        return sem.is_sibling_completed(Lane.HUNT)

    limiter = teams_module._DynamicStageLimiter(base_limit=1, boosted_limit=2, is_boosted=_boosted)
    pipeline = teams_module.StreamingAdjudication(
        analysis_workers=2, judging_workers=2, base_analysis_workers=1, base_judging_workers=1,
        is_boosted=_boosted, on_discovery=lambda *_: None, on_verify_refute=lambda *_: None,
    )
    pipeline._enqueue(pool="analysis", kind="discovery", priority=1, payload="package", bounce_index=0)
    sem.add_listener(limiter.notify)
    sem.add_listener(pipeline.notify_boost)
    done: list[str] = []

    def _take_slot() -> None:
        with limiter.slot():
            done.append("slot")

    def _take_unit() -> None:
        assert pipeline._pop_elastic() is not None
        done.append("unit")

    threads = [threading.Thread(target=target, daemon=True) for target in (_take_slot, _take_unit)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=6)

    assert sorted(done) == ["slot", "unit"]
    assert limiter.current_limit() == 2


def test_cross_lane_semaphore_dual_active_lanes_utilize_all_twelve_slots(
    tmp_path: Path,
) -> None:
    run_root = tmp_path / "run_dual"
    attempt_root = run_root / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    lead_sem = CrossLaneTeamSemaphore.for_run(run_root, 7, attempt_root=attempt_root, poll_seconds=0.01)
    hunt_sem = CrossLaneTeamSemaphore.for_run(run_root, 7, attempt_root=attempt_root, poll_seconds=0.01)

    held: list[Any] = []
    acquired_slots: list[int] = []
    try:
        for _ in range(4):
            cm = lead_sem.acquire(Lane.LEAD, wait_seconds=0.2)
            acquired_slots.append(cm.__enter__().slot)
            held.append(cm)
        for _ in range(4):
            cm = hunt_sem.acquire(Lane.HUNT, wait_seconds=0.2)
            acquired_slots.append(cm.__enter__().slot)
            held.append(cm)
        assert sorted(acquired_slots) == list(range(8))
    finally:
        for cm in reversed(held):
            cm.__exit__(None, None, None)


@pytest.fixture(scope="module")
def minimal_review_fixture(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    from appsec_review.review.identity import sha256_hex

    base = tmp_path_factory.mktemp("cross-lane-boost-fixture")
    run_id = "2026-12-16-0099"
    target_snap = "target-sha256:" + "8" * 64
    run_root = base / "runs" / run_id
    target_root = base / "target"
    src_rel = "src/handler.cpp"
    src_file = target_root / src_rel
    src_file.parent.mkdir(parents=True, exist_ok=True)
    src_lines = [
        "int handle_req(const char* raw_sql) {",
        "    return db_exec_direct(raw_sql);",
        "}",
    ]
    src_bytes = ("\n".join(src_lines) + "\n").encode("utf-8")
    src_file.write_bytes(src_bytes)
    src_sha = hashlib.sha256(src_bytes).hexdigest()

    def _loc(tag: str) -> SourceLocation:
        return SourceLocation(
            target_snap,
            src_rel,
            src_sha,
            0,
            max(0, len(src_bytes) - 1),
            1,
            3,
            1,
            1,
            {"native": tag},
            "fixture-exact",
            1.0,
            False,
        )

    graph_fp = index_fingerprint(
        name="graph",
        target_snapshot=target_snap,
        producer_artifacts=[{"sha256": "1" * 64}],
        tool_identity={"tool": "codeql-fixture"},
        parser_identity="p/1",
        normalizer_identity="n/1",
        mapping_identity="m/1",
    )
    graph_db = run_root / "data" / "indices" / "graph" / "cpp-main.sqlite"
    gb = IndexBuilder(
        graph_db,
        name="graph",
        fingerprint=graph_fp,
        target_snapshot=target_snap,
        shard_id="cpp-main",
    )
    sym_ident = LogicalIdentity.derive(EntityKind.SYMBOL, target_snap, {"path": src_rel, "name": "handle_req"})
    entry_ident = LogicalIdentity.derive(EntityKind.ENTRY_POINT, target_snap, {"path": src_rel, "entry": "handle_req"})
    gb.add_entity(
        EntityRecord(
            entry_ident,
            "handle_req",
            "handle_req",
            "entry handle_req",
            {"admissibility": {"direct_eligible": True}},
            _loc("entry_handle_req"),
        )
    )
    gb.add_entity(
        EntityRecord(
            sym_ident,
            "handle_req",
            "svc::handle_req",
            "handle_req",
            {"qualified_name": "svc::handle_req", "resolution_tier": "hybrid_fused"},
            _loc("sym_handle_req"),
        )
    )
    gb.add_coverage("graph:cpp-main", "complete")
    graph_sha = gb.build()
    graph_shard = IndexIdentity(
        "graph",
        "appsec-review/retrieval-index/2",
        graph_sha,
        graph_fp,
        graph_db.relative_to(run_root).as_posix(),
        {"producer": "codeql"},
        (),
        "cpp-main",
    )

    source_fp = index_fingerprint(
        name="source",
        target_snapshot=target_snap,
        producer_artifacts=[{"sha256": "2" * 64}],
        tool_identity={"tool": "catalog-fixture"},
        parser_identity="p/1",
        normalizer_identity="n/1",
        mapping_identity="m/1",
    )
    source_db = run_root / "data" / "indices" / "source" / "source-main.sqlite"
    sb = IndexBuilder(
        source_db,
        name="source",
        fingerprint=source_fp,
        target_snapshot=target_snap,
        shard_id="source-main",
    )
    s_ident = LogicalIdentity.derive(EntityKind.SOURCE_FILE, target_snap, {"path": src_rel})
    sb.add_entity(
        EntityRecord(
            s_ident,
            src_rel,
            src_rel,
            "handler",
            {"language": "cpp", "lines": src_lines},
            _loc("src_handler"),
        )
    )
    sb.add_coverage("source:source-main", "complete")
    source_sha = sb.build()
    source_shard = IndexIdentity(
        "source",
        "appsec-review/retrieval-index/2",
        source_sha,
        source_fp,
        source_db.relative_to(run_root).as_posix(),
        {"producer": "catalog"},
        (),
        "source-main",
    )

    manifest_path = run_root / "data" / "manifest.json"
    write_manifest(
        manifest_path,
        run_id=run_id,
        target_snapshot=target_snap,
        target_root=target_root,
        indexes=[graph_shard, source_shard],
    )

    raw_toml = toml_document(REPO_ROOT / "appsec-review.toml")
    base_settings = parse_inference_review_settings(
        raw_toml["jobs"]["job_inference_security_review"]["settings"]
    )
    registry = load_registry(REPO_ROOT)
    vocabulary, crosswalk = _taxonomy(REPO_ROOT)
    covers = load_persona_covers(REPO_ROOT, registry)
    role_tools = {name: tuple(val.get("tools", ())) for name, val in registry["roles"].items()}
    schemas = SchemaSet(REPO_ROOT / SCHEMA_DIRECTORY)

    return {
        "run_id": run_id,
        "run_root": run_root,
        "manifest_path": manifest_path,
        "src_rel": src_rel,
        "src_sha": src_sha,
        "src_id": s_ident.value,
        "fn_id": sym_ident.value,
        "entry_id": entry_ident.value,
        "sha256_hex": sha256_hex,
        "base_settings": base_settings,
        "vocabulary": vocabulary,
        "crosswalk": crosswalk,
        "covers": covers,
        "role_tools": role_tools,
        "schemas": schemas,
        "bundles": {},
        "populations": {},
        "population_lock": threading.Lock(),
    }


def _make_hunt_packages(fx: dict[str, Any], count: int) -> list[PackageWork]:
    sha256_hex = fx["sha256_hex"]
    src_id = fx["src_id"]
    fn_id = fx["fn_id"]
    entry_id = fx["entry_id"]
    rel_path = fx["src_rel"]
    fsha = fx["src_sha"]
    works: list[PackageWork] = []
    for idx in range(count):
        pid = f"hunt_pkg-{idx:04d}"
        doc = {
            "schema": "appsec-review/review-package/7",
            "kind": "hunt",
            "lane": "hunt",
            "lead_family": None,
            "package_id": pid,
            "scope": {
                "component_id": "component:svc",
                "build_unit_id": "svc",
                "partition_key": f"svc#{pid}",
                "source_ids": [src_id],
                "operation": {
                    "source_id": src_id,
                    "path": rel_path,
                    "file_sha256": fsha,
                    "start_line": 1,
                    "end_line": 3,
                    "questions": [f"audit handle_req {idx}"],
                    "limitations": [],
                    "model_context": [],
                },
            },
            "lead_menu": [],
            "context": [],
            "coverage_gaps": [],
            "proof_obligations": [],
            "retrieval": {
                "entity_ids": [src_id, entry_id, fn_id],
                "graph_families": ["entry_point"],
            },
            "neighborhood": {
                "rule": "appsec-review/package-neighborhood/3",
                "function": {
                    "symbol": fn_id,
                    "name": "handle_req",
                    "path": rel_path,
                    "start_line": 1,
                    "file_sha256": fsha,
                    "basis": "exact",
                },
                "entries": [{"ref": entry_id, "role": "entry_point", "summary": "entry handle_req"}],
                "sinks": [],
                "ranges": [],
                "guards": [],
                "callers": [],
                "callees": [],
                "flows": [],
                "corroboration": [],
            },
        }
        works.append(
            PackageWork(
                package_id=pid,
                lane=Lane.HUNT,
                sha256=sha256_hex(doc),
                document=doc,
                rank=(idx, pid),
                basis=sha256_hex({"pkg": pid, "fn": fn_id}),
                entities=(src_id, entry_id, fn_id),
                unit_key=f"unit:{pid}",
            )
        )
    return works


def _one_round_settings(base: InferenceSecurityReviewSettings, review_teams: Any) -> InferenceSecurityReviewSettings:
    return replace(
        base,
        teams=replace(base.teams, review_teams=review_teams, red_per_team=1, blue_per_team=1, verifier_per_team=1),
        rounds=replace(base.rounds, max_rounds=1, stable_rounds_required=1, selective_followup_enabled=False,
                       max_reanalysis_bounces=0),
        retry=replace(base.retry, max_attempts=1),
    )


def _run_hunt_lane(case_dir: Path, fx: dict[str, Any], settings: InferenceSecurityReviewSettings,
                   packages: list[PackageWork], infer: Any, semaphore: Any) -> tuple[dict[str, Any], bytes]:
    """Run the hunt lane on a copy of the fixture run; ``semaphore`` builds the lane's team limit."""
    run_copy = case_dir / "runs" / fx["run_id"]
    shutil.copytree(fx["run_root"], run_copy)
    manifest_path = run_copy / "data" / "manifest.json"
    attempt_root = run_copy / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    ledger_path = attempt_root / "hunt_review" / "teams" / "ledger.jsonl"
    ledger_path.parent.mkdir(parents=True)
    ctx = ReviewContext(
        run_root=run_copy,
        run_id=fx["run_id"],
        repository_root=REPO_ROOT,
        settings=settings,
        core=RetrievalCore(run_copy.parent, fx["run_id"], manifest_path=manifest_path,
                           manifest_sha256=file_sha256(manifest_path)),
        infer=infer,
        attempt_id="attempt_0001",
        attempt_root=attempt_root,
        receipts_root=attempt_root / "cells",
        budget=JobBudget(attempt_root / "budget", settings.budgets),
        semaphore=semaphore(run_copy, attempt_root),
        vocabulary=fx["vocabulary"],
        crosswalk=fx["crosswalk"],
        covers=fx["covers"],
        role_tools=fx["role_tools"],
        schemas=fx["schemas"],
        accepted_cwe_ids=frozenset({"CWE-89"}),
        rule_predicates={},
        source_languages={fx["src_id"]: "cpp"},
        build_unit_languages={"svc": ("cpp",)},
        index_names=("source", "graph"),
        available_sources=(),
        _bundles=fx["bundles"],
        _populations=fx["populations"],
        _population_lock=fx["population_lock"],
    )
    doc = run_lane(ctx, Lane.HUNT, packages, other_lane_count=2, ledger_path=ledger_path,
                   stream="hunt_review.teams", signal_dir=attempt_root / "lanes")
    assert lane_completed_marker_path(attempt_root, Lane.HUNT).is_file()
    return doc, ledger_path.read_bytes()


def _team_limit(review_teams: Any) -> Any:
    return lambda run_root, attempt_root: team_semaphore_for_run(
        run_root, review_teams, attempt_root=attempt_root,
        lane_events={Lane.LEAD: threading.Event(), Lane.HUNT: threading.Event()})


def _no_claims() -> ModelResult:
    return ModelResult(proposal={"schema": TURN_SCHEMA, "action": "final", "result": {"claims": []}},
                       input_tokens=25, output_tokens=10)


def test_open_lane_runs_a_team_per_free_slot_with_the_result_of_a_fixed_count(
    tmp_path: Path, minimal_review_fixture: dict[str, Any],
) -> None:
    fx = minimal_review_fixture
    packages = _make_hunt_packages(fx, 6)
    limits: dict[Any, Any] = {}
    peaks: dict[Any, int] = {}
    held_files: dict[Any, int] = {}

    def run(review_teams: Any, together: int) -> tuple[dict[str, Any], bytes]:
        lock, active = threading.Lock(), 0
        reached = threading.Event()

        def infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
            nonlocal active
            with lock:
                active += 1
                peaks[review_teams] = max(peaks.get(review_teams, 0), active)
                held = sum(1 for number in range(8) if limits[review_teams].slot_path(number).exists())
                held_files[review_teams] = max(held_files.get(review_teams, 0), held)
                if active == together:
                    reached.set()
            reached.wait(timeout=3.0)
            with lock:
                active -= 1
            return _no_claims()

        def limit(run_root: Path, attempt_root: Path) -> Any:
            limits[review_teams] = _team_limit(review_teams)(run_root, attempt_root)
            return limits[review_teams]

        return _run_hunt_lane(tmp_path / str(review_teams), fx, _one_round_settings(fx["base_settings"], review_teams),
                              packages, infer, limit)

    open_doc, open_ledger = run("auto", together=6)
    fixed_doc, fixed_ledger = run(2, together=2)

    assert peaks == {"auto": 6, 2: 2}
    assert isinstance(limits["auto"], OpenTeamSemaphore) and not isinstance(limits[2], OpenTeamSemaphore)
    assert held_files["auto"] == 0 and held_files[2] >= 1
    assert _normalize_ledger(open_ledger) == _normalize_ledger(fixed_ledger)
    assert set(open_doc) == set(fixed_doc)
    for key in LANE_RESULT_KEYS:
        assert _strip_execution_paths_and_receipts(open_doc[key]) == _strip_execution_paths_and_receipts(
            fixed_doc[key]), key


def test_open_lane_accounts_for_every_package_when_the_budget_runs_out(
    tmp_path: Path, minimal_review_fixture: dict[str, Any],
) -> None:
    fx = minimal_review_fixture
    settings = _one_round_settings(fx["base_settings"], "auto")
    settings = replace(settings, budgets=replace(settings.budgets, max_model_turns=2))
    packages = _make_hunt_packages(fx, 40)
    calls: list[str] = []

    def infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        calls.append(req.role)
        return _no_claims()

    doc, _ledger = _run_hunt_lane(tmp_path, fx, settings, packages, infer, _team_limit("auto"))

    assert len(calls) == 2
    assert set(doc["packages"]) == {work.package_id for work in packages}
    assert len(doc["launched"]) < len(packages)
    unlaunched = set(doc["packages"]) - set(doc["launched"])
    assert unlaunched <= {row["package_id"] for row in doc["coverage"] if row.get("package_id")}, doc["coverage"][:2]


LANE_RESULT_KEYS = ("allocation", "packages", "launched", "expected_cells", "proposals", "triage", "proposal_audit",
                    "judging", "rounds", "variant_seeds", "coverage", "capabilities", "counts")


def _normalize_ledger(raw: bytes) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in raw.decode("utf-8").splitlines():
        ev = json.loads(line)
        ev.pop("event_id", None)
        ev.pop("prev_event_sha256", None)
        body = ev.get("body")
        if isinstance(body, dict):
            if isinstance(body.get("cell"), dict):
                body["cell"]["receipt_sha256"] = "<receipt>"
            if isinstance(body.get("relation"), dict) and body["relation"].get("retrieval_receipt_sha256"):
                body["relation"]["retrieval_receipt_sha256"] = "<receipt>"
        rows.append(ev)
    return rows


def _strip_execution_paths_and_receipts(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: (
                "<receipt>"
                if k in {"receipt_sha256", "retrieval_receipt_sha256"} and v is not None
                else "<path>"
                if k == "path" and isinstance(v, str)
                else _strip_execution_paths_and_receipts(v)
            )
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_strip_execution_paths_and_receipts(x) for x in obj]
    return obj


@pytest.mark.parametrize("trigger", ["in_memory", "disk_marker"])
def test_streaming_hunt_lane_expands_on_lead_completion_preserving_cell_fingerprints_and_ledger(
    tmp_path: Path,
    minimal_review_fixture: dict[str, Any],
    trigger: str,
) -> None:
    fx = minimal_review_fixture
    settings = _one_round_settings(fx["base_settings"], 2)
    packages = _make_hunt_packages(fx, 6)

    def _execute_hunt(*, boost: bool, label: str) -> tuple[dict[str, Any], bytes, int, int]:
        shared_events = {Lane.LEAD: threading.Event(), Lane.HUNT: threading.Event()}
        built: dict[str, Any] = {}

        def limit(run_root: Path, attempt_root: Path) -> CrossLaneTeamSemaphore:
            built["attempt_root"] = attempt_root
            built["semaphore"] = CrossLaneTeamSemaphore.for_run(
                run_root,
                2,
                attempt_root=attempt_root,
                lane_events=shared_events if trigger == "in_memory" else None,
                boosted_slots=4 if boost else 2,
                poll_seconds=0.01,
            )
            return built["semaphore"]

        active_lock = threading.Lock()
        active_red = 0
        peak_before = 0
        peak_after = 0
        lead_marked = False
        two_entered = threading.Event()
        release_wave1 = threading.Event()

        def infer_fn(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
            nonlocal active_red, peak_before, peak_after
            assert timeout_seconds > 0
            if req.role == Role.HYPOTHESIS_HUNTER.value:
                with active_lock:
                    active_red += 1
                    if not lead_marked:
                        peak_before = max(peak_before, active_red)
                    else:
                        peak_after = max(peak_after, active_red)
                    if active_red >= 2:
                        two_entered.set()
                try:
                    if not lead_marked:
                        release_wave1.wait(timeout=2.0)
                    else:
                        time.sleep(0.06)
                    return ModelResult(
                        proposal={"schema": TURN_SCHEMA, "action": "final", "result": {"claims": []}},
                        input_tokens=25,
                        output_tokens=10,
                    )
                finally:
                    with active_lock:
                        active_red -= 1
            return ModelResult(
                proposal={"schema": TURN_SCHEMA, "action": "final", "result": {}},
                input_tokens=20,
                output_tokens=10,
            )

        def _controller() -> None:
            nonlocal lead_marked
            assert two_entered.wait(timeout=3.0)
            time.sleep(0.04)
            if boost:
                with active_lock:
                    lead_marked = True
                if trigger == "in_memory":
                    shared_events[Lane.LEAD].set()
                    built["semaphore"]._notify_listeners()
                else:
                    write_lane_completed_marker(built["attempt_root"], Lane.LEAD)
                time.sleep(0.08)
            release_wave1.set()

        ctrl = threading.Thread(target=_controller)
        ctrl.start()
        doc, ledger = _run_hunt_lane(tmp_path / label, fx, settings, packages, infer_fn, limit)
        ctrl.join(timeout=5.0)
        return doc, ledger, peak_before, peak_after

    boosted_doc, boosted_ledger, peak_before_boost, peak_after_boost = _execute_hunt(
        boost=True, label=f"boosted-{trigger}"
    )
    baseline_doc, baseline_ledger, base_before, _base_after = _execute_hunt(
        boost=False, label=f"baseline-{trigger}"
    )

    assert peak_before_boost == 2
    assert base_before == 2
    assert peak_after_boost >= 3, f"expected dynamic expansion >=3 after {trigger}, got {peak_after_boost}"
    assert peak_after_boost <= 4

    assert _normalize_ledger(boosted_ledger) == _normalize_ledger(baseline_ledger)
    assert boosted_doc["expected_cells"] == baseline_doc["expected_cells"]
    assert boosted_doc["packages"] == baseline_doc["packages"]
    for key in LANE_RESULT_KEYS:
        assert _strip_execution_paths_and_receipts(boosted_doc[key]) == _strip_execution_paths_and_receipts(
            baseline_doc[key]
        ), f"Lane document key {key!r} differed after dynamic cross-lane boost"


def test_curation_and_investigation_inline_fast_path_and_parallel_call_bounds() -> None:
    """Single-batch or max_workers=1 runs inline on the calling thread, and parallel
    max_calls bounds preserve deterministic canonical fallback decisions."""
    _encoded, files, reader = _four_component_native_catalog()
    discovered = discover_native_dependencies(
        source_fingerprint=SNAPSHOT,
        files=files,
        invocations=[],
        artifacts=[],
        read_file=reader,
        bounds=NATIVE_BOUNDS,
    )
    caller_threads: set[int] = set()
    main_ident = threading.get_ident()

    def inline_propose(stage: str, payload: dict[str, Any]) -> dict[str, Any]:
        caller_threads.add(threading.get_ident())
        if stage == "curate":
            return {
                "schema": CURATION_SCHEMA,
                "input_records": payload["input_records"],
                "libraries": sorted(
                    [
                        {
                            "name": row["native_name"],
                            "kind": "library",
                            "candidate_ids": [row["candidate_id"]],
                            "supporting_paths": sorted(row["context_paths"]),
                            "basis": "Inline batch.",
                        }
                        for row in payload["candidates"]
                    ],
                    key=lambda item: item["name"],
                ),
                "sdk_groups": [],
                "rejected_candidate_ids": [],
                "uncertain_candidate_ids": [],
            }
        if stage == "plan":
            return {
                "schema": PLAN_SCHEMA,
                "candidate_id": payload["candidate_id"],
                "files": payload["available_files"][:1],
                "version_patterns": ["VERSION"],
            }
        return {"schema": METADATA_SCHEMA, "candidate_id": payload["candidate_id"], "claims": []}

    # 1. Single batch (len(batches) == 1) stays inline on main thread even with max_workers=4
    cur_single = curate_native_components(
        discovered,
        files,
        propose=inline_propose,
        bounds=replace(NativeInferenceBounds(), batch_candidates=16),
        max_workers=4,
    )
    assert caller_threads == {main_ident}

    # 2. Parallel curation with tight max_calls=2 matches max_workers=1 byte-for-byte
    tight_bounds = replace(NativeInferenceBounds(), batch_candidates=1, max_calls=2)
    cur_par_tight = curate_native_components(
        discovered, files, propose=inline_propose, bounds=tight_bounds, max_workers=4
    )
    cur_ser_tight = curate_native_components(
        discovered, files, propose=inline_propose, bounds=tight_bounds, max_workers=1
    )
    assert canonical_json(cur_par_tight) == canonical_json(cur_ser_tight)
    assert cur_par_tight["metrics"]["omitted_candidates"] == 2

    # 3. Single root investigation stays inline on main thread even with max_workers=4
    caller_threads.clear()
    one_cand_disc = {
        **cur_single["discovery"],
        "candidates": cur_single["discovery"]["candidates"][:1],
    }
    investigate_native_metadata(
        one_cand_disc,
        files,
        read_file=reader,
        propose=inline_propose,
        bounds=NativeInferenceBounds(),
        max_workers=4,
    )
    assert caller_threads == {main_ident}
