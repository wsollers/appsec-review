"""Focused regressions for first-party seed priority, C/C++ outside-DB filtering, and Clang gap dedup."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from appsec_review import seeding
from appsec_review.config.seeding import SeededSettings
from appsec_review.jobs.job_clang_static_analysis import JOB_ID, build_job
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    SourceLocation,
    write_manifest,
)
from appsec_review.retrieval.index import INDEX_SCHEMA
from appsec_review.runtime import UnitExecutor
from appsec_review.runtime.artifacts import GapStreamWriter, iter_instance_gaps
from appsec_review.seeding import units as seed_units
from appsec_review.storage import file_sha256
from tests import seeded_clang_support as sc

SNAPSHOT = "a" * 64


def _build_observation_manifest(
    run_root: Path,
    target_root: Path,
    shard_id: str,
    observations: list[dict[str, Any]],
) -> tuple[Path, dict[str, str]]:
    fingerprint = hashlib.sha256(shard_id.encode("utf-8")).hexdigest()
    shard_path = run_root / "data" / "indices" / "observations" / shard_id / f"{fingerprint}.sqlite"
    builder = IndexBuilder(
        shard_path,
        name="observations",
        fingerprint=fingerprint,
        target_snapshot=SNAPSHOT,
        shard_id=shard_id,
    )
    for ordinal, item in enumerate(observations):
        identity = LogicalIdentity.derive(
            EntityKind.TOOL_OBSERVATION,
            SNAPSHOT,
            {"shard": shard_id, "ordinal": ordinal},
        )
        location = None
        if item.get("path") is not None and item.get("start") is not None:
            start = int(item["start"])
            end = int(item.get("end", start))
            location = SourceLocation(
                SNAPSHOT,
                item["path"],
                "b" * 64,
                0,
                16,
                start,
                end,
                1,
                1,
                {"tool": item.get("tool", "tool-semgrep")},
                "producer-line-location",
                1.0,
            )
        builder.add_entity(
            EntityRecord(
                identity,
                f"{shard_id}-{ordinal}",
                item.get("rule", "r1"),
                item.get("rule", "r1"),
                {
                    "tool_id": item.get("tool", "tool-semgrep"),
                    "native_rule_id": item.get("rule", "r1"),
                    "native_severity": item.get("severity", "MEDIUM"),
                    "category": item.get("category", "source_sast"),
                },
                location,
            )
        )
    sha = builder.build()
    index = IndexIdentity(
        "observations",
        INDEX_SCHEMA,
        sha,
        fingerprint,
        shard_path.relative_to(run_root).as_posix(),
        {"job": "job_evidence_collection", "producer": shard_id},
        (),
        shard_id,
    )
    manifest_path = run_root / "data" / "indices" / "manifests" / f"{shard_id}.json"
    write_manifest(
        manifest_path,
        run_id="run-seed-test",
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=(index,),
    )
    ref = {
        "path": manifest_path.relative_to(run_root).as_posix(),
        "sha256": file_sha256(manifest_path),
    }
    return manifest_path, ref


def test_first_party_seeds_prioritized_ahead_of_test_and_third_party_seeds(tmp_path: Path) -> None:
    """When 300 third_party/ C seeds and 80 first-party src/ C++ seeds compete for seed_limit=100,
    all 80 first-party src/ seeds are selected (0 first-party seeds dropped)."""
    assert seeding.seed_path_tier("src/request.cpp") == seeding.PATH_TIER_FIRST_PARTY
    assert seeding.seed_path_tier("src/contest.cpp") == seeding.PATH_TIER_FIRST_PARTY
    assert seeding.seed_path_tier("src/attest.cpp") == seeding.PATH_TIER_FIRST_PARTY
    assert seeding.seed_path_tier("src/vendor_api.cpp") == seeding.PATH_TIER_FIRST_PARTY
    assert seeding.seed_path_tier("gameserver/src/udp_protocol_test.cpp") == seeding.PATH_TIER_TEST
    assert seeding.seed_path_tier("tests/unit_auth.cpp") == seeding.PATH_TIER_TEST
    assert seeding.seed_path_tier("third_party/zlib/inflate.c") == seeding.PATH_TIER_VENDORED
    assert seeding.seed_path_tier("third_party/zlib/test/example.c") == seeding.PATH_TIER_VENDORED
    assert seeding.seed_path_tier("vendor/cjson/cJSON.c") == seeding.PATH_TIER_VENDORED
    assert seeding.seed_path_tier("node_modules/pkg/addon.cc") == seeding.PATH_TIER_VENDORED

    run_root = tmp_path / "run"
    target_root = tmp_path / "target"
    target_root.mkdir(parents=True)

    vendored_files = (
        "third_party/zlib/inflate.c",
        "third_party/lz4/lib/lz4.c",
        "third_party/cjson/cJSON.c",
        "third_party/bzip2/bzlib.c",
    )
    first_party_files = (
        "src/request.cpp",
        "src/store.cpp",
        "src/session.cpp",
        "src/worker.cpp",
    )
    scope = seeding.ProjectScope(
        "build-unit-mixed",
        ".",
        tuple({"path": p} for p in (*vendored_files, *first_party_files, "app/src/media_test.cpp")),
    )

    observations: list[dict[str, Any]] = []
    # 300 vendored C seeds with CRITICAL/HIGH severity that previously beat LOW/MEDIUM src/ seeds.
    for idx in range(300):
        vpath = vendored_files[idx % len(vendored_files)]
        observations.append({
            "path": vpath,
            "start": idx + 1,
            "severity": "CRITICAL" if idx % 2 == 0 else "HIGH",
        })
    # 80 first-party src/ C++ seeds with LOW/MEDIUM severity.
    expected_first_party_keys: set[tuple[str, int, int]] = set()
    for idx in range(80):
        fpath = first_party_files[idx % len(first_party_files)]
        line = idx + 10
        observations.append({
            "path": fpath,
            "start": line,
            "severity": "LOW" if idx >= 20 else "MEDIUM",
        })
        expected_first_party_keys.add((fpath, line, line))
    # 10 test C++ seeds (tier 1: after first-party tier 0, ahead of third_party tier 2).
    expected_test_keys: set[tuple[str, int, int]] = set()
    for idx in range(10):
        line = idx + 1
        observations.append({
            "path": "app/src/media_test.cpp",
            "start": line,
            "severity": "CRITICAL",
        })
        expected_test_keys.add(("app/src/media_test.cpp", line, line))

    _, manifest_ref = _build_observation_manifest(run_root, target_root, "mixed-seeds", observations)
    plan = seeding.extract_seeds(run_root, [manifest_ref], [scope], seed_limit=100)
    selected = plan.for_scope("build-unit-mixed")

    assert selected.total == 390
    assert selected.dropped == 290
    assert len(selected.seeds) == 100
    kept_keys = set(selected.rows)
    assert expected_first_party_keys <= kept_keys
    assert expected_test_keys <= kept_keys
    kept_vendored = [key for key in kept_keys if key[0].startswith("third_party/")]
    assert len(kept_vendored) == 10

    # Unit selection under unit_limit also prioritizes first-party TUs over test and third_party TUs.
    compile_rows = [
        {"file": "/scratch/source/third_party/zlib/inflate.c", "arguments": ["clang", "-c", "/scratch/source/third_party/zlib/inflate.c"]},
        {"file": "/scratch/source/app/src/media_test.cpp", "arguments": ["clang++", "-c", "/scratch/source/app/src/media_test.cpp"]},
        {"file": "/scratch/source/src/store.cpp", "arguments": ["clang++", "-c", "/scratch/source/src/store.cpp"]},
    ]
    unit_choice = seed_units.select_units(
        compile_rows,
        [
            seeding.Seed("third_party/zlib/inflate.c", 1, 1, rank=0),
            seeding.Seed("app/src/media_test.cpp", 1, 1, rank=0),
            seeding.Seed("src/store.cpp", 50, 50, rank=4),
        ],
        unit_limit=2,
        include_scan_files=10,
        read_text=lambda _p: None,
    )
    assert unit_choice.selected == (1, 2)
    assert unit_choice.uncovered == (("third_party/zlib/inflate.c", 1, 1),)


def test_non_cpp_findings_do_not_pollute_cpp_not_in_database_while_uncompiled_cpp_is_reported(
    tmp_path: Path,
) -> None:
    """Non-C/C++ findings (.py, .yaml, .tf, Dockerfile, .sh) do not pollute C/C++
    seed_file_not_in_database, while uncompiled .cpp/.h files outside all C++ scopes still report it."""
    run_root = tmp_path / "run"
    target_root = tmp_path / "target"
    target_root.mkdir(parents=True)

    mapping = {
        "root": ".",
        "files": [
            {"target_path": "src/request.cpp"},
            {"target_path": "include/request.hpp"},
            {"target_path": "deploy/terraform/main.tf"},
        ],
    }
    cpp_scope = seeding.project_scope(
        "build-unit-cpp",
        mapping,
        compiled_sources={"src/request.cpp"},
    )
    settings = SeededSettings(mode="seeded", seed_limit=50)

    non_cpp_only = [
        {"path": "src/request.cpp", "start": 12, "severity": "HIGH"},
        {"path": "app/service.py", "start": 8, "severity": "HIGH"},
        {"path": "deploy/k8s/backend.yaml", "start": 15, "end": 50, "severity": "MEDIUM"},
        {"path": "deploy/terraform/main.tf", "start": 22, "end": 51, "severity": "HIGH"},
        {"path": "app/Dockerfile", "start": 1, "end": 23, "severity": "LOW"},
        {"path": "app/run.sh", "start": 1, "severity": "LOW"},
        {"path": "openapi.yaml", "start": 406, "end": 409, "severity": "MEDIUM"},
    ]
    manifest_a, _ = _build_observation_manifest(run_root, target_root, "non-cpp-noise", non_cpp_only)
    job_a = SimpleNamespace(
        run_root=run_root,
        input_manifest_path=manifest_a,
        input_manifest_sha256=file_sha256(manifest_a),
    )
    plan_clean = seeding.seed_plan(job_a, [cpp_scope], settings)
    assert plan_clean.for_scope("build-unit-cpp").rows == (("src/request.cpp", 12, 12),)
    assert plan_clean.not_in_database == 0
    assert plan_clean.unlocated == 0
    assert plan_clean.shared_gaps() == []
    section_clean = seeding.seeded_section(
        depth=3,
        seed_limit=50,
        scope_seeds=plan_clean.for_scope("build-unit-cpp"),
        plan=plan_clean,
    )
    assert "file_not_in_database" not in section_clean["status_counts"]
    assert not any("seed_file_not_in_database" in gap for gap in section_clean["gaps"])

    with_uncompiled_cpp = [
        *non_cpp_only,
        {"path": "src/uncompiled_feature.cpp", "start": 44, "severity": "HIGH"},
        {"path": "legacy/orphan.h", "start": 9, "severity": "MEDIUM"},
    ]
    manifest_b, _ = _build_observation_manifest(run_root, target_root, "with-uncompiled-cpp", with_uncompiled_cpp)
    job_b = SimpleNamespace(
        run_root=run_root,
        input_manifest_path=manifest_b,
        input_manifest_sha256=file_sha256(manifest_b),
    )
    plan_gap = seeding.seed_plan(job_b, [cpp_scope], settings)
    assert plan_gap.not_in_database == 2
    assert plan_gap.shared_gaps() == [
        "seed_file_not_in_database: 2 finding locations lie in no CodeQL database scope and cannot seed a neighborhood"
    ]
    section_gap = seeding.seeded_section(
        depth=3,
        seed_limit=50,
        scope_seeds=plan_gap.for_scope("build-unit-cpp"),
        plan=plan_gap,
    )
    assert section_gap["status_counts"]["file_not_in_database"] == 2


def test_job_clang_static_analysis_records_each_gap_once_not_duplicated_in_publish_handoff(
    monkeypatch,
    tmp_path: Path,
) -> None:
    """job_clang_static_analysis emits each scope/unavailable gap once in gaps.jsonl under
    analyze.scopes rather than duplicating all gaps a second time in acceptance.publish_handoff."""
    import appsec_review.jobs.job_clang_static_analysis.job as csa_job

    observations = [
        sc.observation("proj/src/net.cpp", 6, severity="HIGH"),
        sc.observation("deploy/terraform/main.tf", 22, severity="MEDIUM"),
        sc.observation("deploy/k8s/backend.yaml", 15, severity="LOW"),
        sc.observation("other/uncompiled.cpp", 9, severity="HIGH"),
    ]
    staged = sc.stage(tmp_path, observations=observations)
    scope = sc.index_scope(staged)
    accepted = {
        "handoff": {"source_fingerprint": sc.SNAPSHOT},
        "handoff_sha256": "c" * 64,
        "manifest": {
            "path": staged.manifest_path.relative_to(staged.run_root).as_posix(),
            "sha256": staged.manifest_sha,
        },
    }
    unavailable = {"build-unit-missing": "accepted C++ project has no compile commands"}
    monkeypatch.setattr(csa_job, "accepted_cpp_scopes", lambda _root: (accepted, [scope], unavailable))

    executor = sc.StaticExecutor(staged.run_root, fail=(("analyze", "net"),))
    job_def = build_job(executor_factory=lambda _u: executor)

    base_unit = staged.unit("analyze.scopes", {}, seeded=sc.SEEDED, job_id=JOB_ID)
    base_unit.job.config.settings.update(sc.STATIC_SETTINGS)

    attempt_dir = staged.run_root / "jobs" / JOB_ID / "default" / "attempt_0001"
    attempt_dir.mkdir(parents=True, exist_ok=True)
    gap_writer = GapStreamWriter(attempt_dir / "gaps.jsonl", job_id=JOB_ID)
    job_ctx = SimpleNamespace(
        **vars(base_unit.job),
        attempt_root=attempt_dir,
        record_gap=lambda item, *, unit_id="job.execute", **kw: gap_writer.write(
            item,
            unit_id=unit_id,
            code=kw.get("code"),
        ),
    )

    execution = UnitExecutor(job_def.units).execute(job_ctx)
    gap_writer.close()

    assert execution["status"] == "COMPLETED_WITH_GAPS"
    published = execution["outputs"]["acceptance.publish_handoff"]
    assert published["terminal_status"] == "SUCCEEDED"
    assert published["gaps"] == []

    summary = json.loads((staged.run_root / published["artifact"]["path"]).read_text(encoding="utf-8"))
    expected_gaps = summary["gaps"]
    assert len(expected_gaps) >= 3
    assert summary["counts"]["gap_count"] == len(expected_gaps)
    # Non-C/C++ (.tf, .yaml) excluded; only uncompiled.cpp counted as 1 outside location.
    assert any("seed_file_not_in_database: 1 finding locations" in gap for gap in expected_gaps)
    assert any("build-unit-missing: accepted C++ project has no compile commands" == gap for gap in expected_gaps)

    recorded_gaps = list(iter_instance_gaps(attempt_dir))
    assert len(recorded_gaps) == len(expected_gaps)
    assert gap_writer.gap_count == len(expected_gaps)
    assert [gap.reason for gap in recorded_gaps] == expected_gaps
    assert {gap.unit_id for gap in recorded_gaps} == {"analyze.scopes"}
    assert len({gap.gap_id for gap in recorded_gaps}) == len(recorded_gaps)
