"""RP-01 focused unit regressions: producer -> review/units.py scale normalization and monotonicity."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.job_review_prioritization import build_job
from appsec_review.jobs.job_review_prioritization.composite import (
    COMPOSITE_SCORE_IDENTITY,
    PRIORITIZATION_SIGNALS_SCHEMA,
    score_normalization,
)
from appsec_review.jobs.job_review_prioritization.inputs import read_json, read_lines
from appsec_review.jobs.job_review_prioritization.job import JOB_ID
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    SourceLocation,
    write_manifest,
)
from appsec_review.review.lead_families import LeadCollection
from appsec_review.review.ranking import MAX_SIGNAL_POINTS, RankWeights
from appsec_review.review.scope import AcceptedScope, BuildUnit, Component, SourceFile as ReviewSourceFile, accept_manifest
from appsec_review.review.units import (
    HOTSPOT_ENTRY_SCHEMA,
    SII_SCORE_IDENTITY,
    _priority_score,
    _unit_score,
    build_units,
    rank_units,
)
from appsec_review.storage import file_sha256
from tests.unit.job_review_prioritization.test_contract import _job_context
from tests.unit.job_review_prioritization.test_signals_and_rewiring import (
    GOLDEN,
    _artifact_ref,
    _publish_handoff,
    _seed_polyglot_run,
)

ROOT = Path(__file__).resolve().parents[3]
BASE_CONFIG = load_config(ROOT / "appsec-review.toml")


def test_rp01_unit_score_is_monotonic_across_one_and_honors_explicit_percent_scale() -> None:
    """Direct _unit_score never guesses percent scale from value > 1.0 (no 356 -> 11 cliff)."""
    samples = [0.0, 0.190407, 0.356061, 0.580781, 1.0, 1.086061, 1.87]
    points = [_unit_score(val) for val in samples]
    assert all(p is not None for p in points)
    assert points == sorted(points)  # type: ignore[type-var]
    assert _unit_score(0.356061) == 356
    assert _unit_score(1.086061) == MAX_SIGNAL_POINTS
    assert _unit_score(1.086061) != 11
    assert _unit_score(0.5807812834224599) == 581 > _unit_score(0.356061)  # type: ignore[operator]

    # Explicit 0..100 scale metadata is strictly monotonic across 1.0 as well.
    pct_samples = [0.0, 0.356, 1.0, 1.086, 55.0, 77.0, 100.0]
    pct_points = [_unit_score(val, scale="0..100") for val in pct_samples]
    assert pct_points == [0, 4, 10, 11, 550, 770, 1000]
    assert pct_points == sorted(pct_points)  # type: ignore[type-var]
    assert _unit_score(100.1, scale="0..100") is None
    assert _unit_score(-0.1, scale="0..100") is None
    assert _unit_score(True, scale="0..100") is None
    assert _unit_score(float("nan")) is None
    assert _unit_score(float("inf")) is None
    with pytest.raises(ValueError, match="unsupported review unit score scale"):
        _unit_score(0.5, scale="0..10")

    # Mapping payloads with explicit scale metadata never guess from value > 1.0.
    assert _priority_score({"score": 0.356, "scale": "0..100"}, 1000) == 4
    assert _priority_score({"score": 1.086, "scale": "0..100"}, 1000) == 11
    assert _priority_score({"score": 55.0, "score_scale": "percent"}, 1000) == 550
    assert _priority_score({"score": 0.356, "scale": "0..1"}, 1000) == 356
    assert _priority_score({"score": 1.086, "scale": "0..1"}, 1000) is None
    assert _priority_score({"score": 0.5, "scale": "bogus"}, 1000) is None
    assert _priority_score(
        {"score": 55.0},
        1000,
        shard={"producer": {"job": JOB_ID, "unit": "publish.index_priority"}},
    ) is None


def test_rp01_producer_boost_crossing_one_is_monotonic_end_to_end_across_all_artifacts(
    tmp_path: Path,
) -> None:
    """Reproduce audit Probe A: rust/src/lib.rs base 0.356061 boosted to raw 1.026061 never drops to 10."""
    # 1. Baseline unboosted run on the same polyglot target. Both runs index every file, not only the hunt entries.
    settings = {
        "sast_silence_min_complexity": 2,
        "index": {**BASE_CONFIG.job(JOB_ID).settings["index"], "file_top_count": 6, "max_indexed_items": 12},
    }
    unboosted_root, unboosted_target, unboosted_snap, unboosted_pins = _seed_polyglot_run(tmp_path / "unboosted")
    unboosted_ctx = _job_context(
        tmp_path / "unboosted",
        unboosted_root,
        unboosted_target,
        unboosted_snap,
        unboosted_pins,
        settings_override=settings,
    )
    job = build_job()
    unboosted_res = job.execute(unboosted_ctx)

    # 2. Change context, zero coverage, a hot profile and SCA reachability push rust/src/lib.rs above 1.0.
    run_root, target, snapshot, handoffs = _seed_polyglot_run(tmp_path / "boosted")
    cc_ref = _artifact_ref(run_root, run_root / "fixture" / "change-context.json", {
        "schema": "appsec-review/change-context-analysis/1",
        "rules": {"priority": "appsec-review/change-context-priority/1"},
        "priority": {
            "top": {
                "files": [{"path": "rust/src/lib.rs", "score": 0.92, "security_relevant": True, "fix_on_fix": True}],
                "functions": [{"path": "rust/src/lib.rs", "start_line": 1, "end_line": 80, "score": 0.95, "security_relevant": True}],
            },
        },
    })
    handoffs["job_change_context_analysis"] = _publish_handoff(
        run_root, "job_change_context_analysis", {"publish.publish_handoff": {"artifact": cc_ref}},
    )
    tc_ref = _artifact_ref(run_root, run_root / "fixture" / "test-coverage.json", {
        "schema": "appsec-review/test-coverage-handoff/1",
        "build_units": [{
            "build_unit_id": "bu-cov",
            "files": [
                {"path": "rust/src/lib.rs", "totals": {"lines_total": 40, "lines_covered": 0}},
                {"path": "web/src/server.js", "totals": {"lines_total": 40, "lines_covered": 40}},
            ],
        }],
    })
    handoffs["job_test_coverage"] = _publish_handoff(
        run_root, "job_test_coverage", {"acceptance.publish_handoff": {"artifact": tc_ref}},
    )
    pd_ref = _artifact_ref(run_root, run_root / "fixture" / "profile-data.json", {
        "schema": "appsec-review/profile-data-handoff/1",
        "build_units": [{
            "build_unit_id": "bu-prof",
            "rows": [{"source": "rust/src/lib.rs", "line": 10, "count": 5000, "hotness_rank": 1, "hotness_population": 20}],
        }],
    })
    handoffs["job_profile_data"] = _publish_handoff(
        run_root, "job_profile_data", {"acceptance.publish_handoff": {"artifact": pd_ref}},
    )
    sca_ref = _artifact_ref(run_root, run_root / "fixture" / "sca-reachability.json", {
        "schema": "appsec-review/sca-reachability/1",
        "osv_matching_mode": "index",
        "advisories": [{
            "advisory_id": "GHSA-xxxx-1111",
            "package_name": "openssl-sys",
            "ecosystem": "crates.io",
            "severity": "critical",
            "reachability": "symbol_reachable",
            "ffi_mechanisms": ["rust_extern"],
            "call_sites": [{
                "path": "rust/src/lib.rs",
                "line": 10,
                "symbol": "crypto",
                "kind": "ffi_boundary",
                "ffi_mechanism": "rust_extern",
            }],
        }],
    })
    handoffs["job_dependency_intelligence"] = _publish_handoff(
        run_root, "job_dependency_intelligence", {"acceptance.publish_handoff": {"sca_reachability": sca_ref}},
    )
    boosted_ctx = _job_context(
        tmp_path / "boosted",
        run_root,
        target,
        snapshot,
        handooffs := handoffs,
        settings_override=settings,
    )
    assert handooffs is handoffs
    boosted_res = job.execute(boosted_ctx)

    unboosted_ranking = read_json(unboosted_root, unboosted_res["outputs"]["prioritize.score"]["artifact"])
    boosted_ranking = read_json(run_root, boosted_res["outputs"]["prioritize.score"]["artifact"])
    unboosted_rust = next(f for f in unboosted_ranking["files"] if f["path"] == "rust/src/lib.rs")
    boosted_rust = next(f for f in boosted_ranking["files"] if f["path"] == "rust/src/lib.rs")

    assert boosted_rust["base_score"] == pytest.approx(0.356061, abs=1e-6)
    assert boosted_rust["raw_score"] == pytest.approx(1.026061, abs=1e-6)
    assert boosted_rust["raw_score"] > 1.0
    # SAST silence raises an entry of the hunt queue only, never its place in the ranking.
    assert boosted_rust["composite_modifiers"]["sast_silence_hunt_boost"] == 0.0
    assert 0.0 < unboosted_rust["score"] < boosted_rust["score"] <= 1.0

    # Direct _unit_score and _priority_score across every published artifact representation
    pub_out = boosted_res["outputs"]["publish.publish_handoff"]
    handoff_doc = read_json(run_root, pub_out["artifact"])
    signals_doc = read_json(run_root, pub_out["prioritization_signals_artifact"])
    assert signals_doc["schema"] == PRIORITIZATION_SIGNALS_SCHEMA
    norm = score_normalization(boosted_ctx.config.settings)
    assert signals_doc["score_normalization"] == norm

    top_rust = next(f for f in handoff_doc["top_files"] if f["path"] == "rust/src/lib.rs")
    hunt_rust = next(h for h in signals_doc["hunt_queue"] if h["item_id"] == "file:rust/src/lib.rs")
    jsonl_path = next(boosted_ctx.attempt_root.rglob("prioritization-signals.jsonl"))
    jsonl_rows = list(read_lines(run_root, _artifact_ref(run_root, jsonl_path)))
    jsonl_rust = next(r for r in jsonl_rows if r["item_id"] == "file:rust/src/lib.rs")

    expected_pts = round(boosted_rust["score"] * MAX_SIGNAL_POINTS)
    unboosted_pts = _priority_score(unboosted_rust, MAX_SIGNAL_POINTS)
    assert unboosted_pts is not None
    assert expected_pts > unboosted_pts
    assert expected_pts > _unit_score(boosted_rust["base_score"])  # type: ignore[operator]
    assert expected_pts != 10

    assert _priority_score(boosted_rust, MAX_SIGNAL_POINTS) == expected_pts
    assert _priority_score(top_rust, MAX_SIGNAL_POINTS) == expected_pts
    assert _priority_score(jsonl_rust, MAX_SIGNAL_POINTS) == expected_pts
    assert hunt_rust["raw_score"] == pytest.approx(
        boosted_rust["raw_score"] + hunt_rust["composite_modifiers"]["sast_silence_hunt_boost"], abs=1e-6)
    assert _priority_score(hunt_rust, MAX_SIGNAL_POINTS, normalization=norm) == round(
        hunt_rust["raw_score"] / norm["maximum"] * MAX_SIGNAL_POINTS) > expected_pts
    assert _unit_score(boosted_rust) == expected_pts
    assert _unit_score(boosted_rust["score"]) == expected_pts
    assert _unit_score(boosted_rust["raw_score"]) == MAX_SIGNAL_POINTS

    # Verify SQLite priority_items shard -> review/units.py build_units & rank_units
    def _units_for(r_root: Path, tgt: Path, res: dict[str, Any]):
        mf = res["outputs"]["publish.publish_handoff"]["index_manifest"]
        sc = accept_manifest(r_root, manifest_path=r_root / mf["path"], manifest_sha256=mf["sha256"])
        rk = read_json(r_root, res["outputs"]["prioritize.score"]["artifact"])
        srcs = tuple(
            ReviewSourceFile(
                item["path"],
                LogicalIdentity.derive(
                    EntityKind.SOURCE_FILE,
                    sc.target_snapshot,
                    {"path": item["path"], "sha256": file_sha256(tgt / item["path"])},
                ).value,
                item["language"],
            )
            for item in rk["files"]
        )
        sc = replace(sc, source_files=srcs)
        return sc, build_units(sc, LeadCollection((), (), {}, None), unit_max_files=1, weights=RankWeights(lps=1000))

    _, unboosted_units = _units_for(unboosted_root, unboosted_target, unboosted_res)
    boosted_scope, boosted_units = _units_for(run_root, target, boosted_res)

    unboosted_lps = {
        u.paths[0]: next(s.value for s in u.signals if s.signal == "lps")
        for u in unboosted_units
    }
    boosted_lps = {
        u.paths[0]: next(s.value for s in u.signals if s.signal == "lps")
        for u in boosted_units
    }
    assert boosted_lps["rust/src/lib.rs"] == expected_pts
    assert unboosted_lps["rust/src/lib.rs"] is not None
    assert boosted_lps["rust/src/lib.rs"] > unboosted_lps["rust/src/lib.rs"]  # type: ignore[operator]
    ranked_paths = [ru.unit.paths[0] for ru in rank_units(boosted_units)]
    assert ranked_paths[0] == "rust/src/lib.rs"

    # Also verify indexed hunt_candidate entities in SQLite carry valid composite normalization
    hunt_entities = [
        row["payload"]
        for row in boosted_scope.store.entities(
            boosted_scope.producer("review_prioritization").shards,
            kinds=("review_signal",),
        )
        if row["payload"].get("routing_kind") == "hunt_candidate"
    ]
    assert hunt_entities
    for hp in hunt_entities:
        assert hp["score_identity"] == COMPOSITE_SCORE_IDENTITY
        assert _priority_score(hp, MAX_SIGNAL_POINTS) == round(hp["score"] * MAX_SIGNAL_POINTS)


def test_rp01_real_source_history_sii_and_hotspot_scores_crossing_one_stay_monotonic(
    tmp_path: Path,
) -> None:
    """Real SII/hotspot 0..100 payloads with score 0.35 vs 1.08 map to 4 < 11 (never 350 > 11)."""
    run_root = tmp_path / "runs" / "2026-12-16-hist"
    target = tmp_path / "target"
    target.mkdir(parents=True)
    snapshot = "d" * 64

    paths = ("src/low_churn.c", "src/higher_churn.c")
    src_records: list[EntityRecord] = []
    hist_records: list[EntityRecord] = []
    review_sources: list[ReviewSourceFile] = []

    for rel, sii_val in zip(paths, (0.35, 1.08), strict=True):
        f = target / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("int f(void) { return 0; }\n", encoding="utf-8")
        sha = file_sha256(f)
        loc = SourceLocation(snapshot, rel, sha, 0, f.stat().st_size, 1, 1, 1, 1, {}, "exact", 1.0)
        sid = LogicalIdentity.derive(EntityKind.SOURCE_FILE, snapshot, {"path": rel, "sha256": sha})
        src_records.append(EntityRecord(sid, rel, rel, rel, {"path": rel, "language": "C"}, loc))
        review_sources.append(ReviewSourceFile(rel, sid.value, "C"))

        hid = LogicalIdentity.derive(EntityKind.HISTORY_SIGNAL, snapshot, {"scope": "file", "path": rel})
        hist_records.append(EntityRecord(
            hid,
            f"file:{rel}",
            rel,
            f"history {rel}",
            {
                "path": rel,
                "sii": {
                    "rank": 2 if sii_val < 1.0 else 1,
                    "tier": 1,
                    "score": sii_val,
                    "inputs": {"relative_churn": {"raw": sii_val, "normalized": sii_val / 100.0}},
                    "missing_inputs": [],
                    "weight_coverage": 1.0,
                },
            },
            loc,
        ))
        hspot_id = LogicalIdentity.derive(EntityKind.HOTSPOT, snapshot, {"scope": "file", "key": rel})
        hist_records.append(EntityRecord(
            hspot_id,
            f"hotspot:file:{rel}",
            rel,
            f"hotspot {rel}",
            {
                "schema": HOTSPOT_ENTRY_SCHEMA,
                "scope": "file",
                "rank": 2 if sii_val < 1.0 else 1,
                "tier": 1,
                "score": sii_val,
                "sii": SII_SCORE_IDENTITY,
            },
            loc,
        ))

    src_db = run_root / "data" / "indices" / "source" / "src.sqlite"
    b_src = IndexBuilder(src_db, name="source", fingerprint="1" * 64, target_snapshot=snapshot, shard_id="source")
    for rec in src_records:
        b_src.add_entity(rec)
    b_src.build()

    hist_db = run_root / "data" / "indices" / "history" / "git-history.sqlite"
    b_hist = IndexBuilder(hist_db, name="history", fingerprint="2" * 64, target_snapshot=snapshot, shard_id="git-history")
    for rec in hist_records:
        b_hist.add_entity(rec)
    b_hist.build()

    mf_path = run_root / "data" / "indices" / "manifests" / "hist.json"
    write_manifest(mf_path, run_id=run_root.name, target_snapshot=snapshot, target_root=target, indexes=[
        IndexIdentity("source", "appsec-review/retrieval-index/2", file_sha256(src_db), "1" * 64,
                      src_db.relative_to(run_root).as_posix(), {"job": "job_target_catalog"}, (), "source"),
        IndexIdentity("history", "appsec-review/retrieval-index/2", file_sha256(hist_db), "2" * 64,
                      hist_db.relative_to(run_root).as_posix(), {"job": "job_source_history_analysis"}, (), "git-history"),
    ])
    scope = replace(
        accept_manifest(run_root, manifest_path=mf_path, manifest_sha256=file_sha256(mf_path)),
        source_files=tuple(review_sources),
    )
    units = build_units(scope, LeadCollection((), (), {}, None), unit_max_files=1)
    by_path = {u.paths[0]: {s.signal: s.value for s in u.signals} for u in units}
    assert by_path["src/low_churn.c"]["sii"] == 4
    assert by_path["src/higher_churn.c"]["sii"] == 11
    assert by_path["src/low_churn.c"]["hotspot"] == 4
    assert by_path["src/higher_churn.c"]["hotspot"] == 11
    ranked = rank_units(units)
    assert [r.unit.paths[0] for r in ranked] == ["src/higher_churn.c", "src/low_churn.c"]


def test_the_place_of_a_path_is_looked_up_without_reading_the_whole_catalog_again() -> None:
    """Every lead and file of a review asks for its place, so a scan per question grows with files times leads."""
    class Catalog(tuple):
        reads = 0

        def __iter__(self):
            self.reads += 1
            return super().__iter__()

    components = Catalog((
        Component("top", ".", "i9"), Component("engine", "engine", "i2"), Component("net-b", "engine/net", "i7"),
        Component("net-a", "engine/net", "i1"), Component("near", "engine/ne", "i0")))
    units = (BuildUnit("client", "engine", "b1", ("cpp",)),)
    files = Catalog((ReviewSourceFile("engine/net/a.c", "first", "cpp"), ReviewSourceFile("engine/net/a.c", "second", "cpp"),
                     ReviewSourceFile("vendor/z.c", "z", "cpp", "vendored")))
    scope = AcceptedScope("run", Path(), Path(), "0" * 64, "snapshot", (), components, units, files, (), {}, ())

    for _again in range(20):
        found = {path: (getattr(scope.component_for(path), "component_id", None),
                        getattr(scope.build_unit_for(path), "build_unit_id", None),
                        getattr(scope.source_for(path), "identity", None), scope.disposition_for(path))
                 for path in ("engine/net/a.c", "engine/net", "engine/network/a.c", "tools/b.c", "vendor/z.c")}
        assert scope.component_for(None) is scope.build_unit_for(None) is scope.source_for(None) is None
    assert found == {
        "engine/net/a.c": ("net-a", "client", "first", "first_party"),
        "engine/net": ("net-a", "client", None, "first_party"),
        "engine/network/a.c": ("engine", "client", None, "first_party"),
        "tools/b.c": ("top", None, None, "first_party"),
        "vendor/z.c": ("top", None, "z", "vendored")}
    assert (components.reads, files.reads) == (1, 1)
    moved = replace(scope, components=(Component("only", "engine", "i"),))
    assert moved.component_for("engine/net/a.c").component_id == "only" and moved.component_for("tools/b.c") is None
