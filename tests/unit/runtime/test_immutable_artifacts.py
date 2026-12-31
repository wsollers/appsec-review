"""Unit tests for the immutable directory pipeline and Python ``Artifact`` contracts."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3
import stat
import time

import pytest

from appsec_review.config import load_config
from appsec_review.interchange import GapCode, artifact_reference_from_mapping, producer_gap
from appsec_review.runtime import (
    Artifact,
    GraphRunner,
    Job,
    JobRegistry,
    JobRunner,
    Unit,
    prepare_topological_restart,
)
from appsec_review.runtime.artifacts import (
    MAX_STATUS_JSON_BYTES,
    GapStreamWriter,
    iter_instance_gaps,
    read_instance_status,
    resolve_artifact_inputs,
    resolve_current_attempt,
    unseal_tree,
)
from appsec_review.runtime.contracts import validate_job_artifacts, validate_registry_contracts
from appsec_review.runtime.dependencies import graph_dependencies
from tests.capture_fakes import build_capture_toml


def _write_test_config(root: Path, job_ids: tuple[str, ...]) -> Path:
    sections = [
        "[runtime]",
        'runs_dir = "runs"',
        'data_dir = "data"',
        "",
    ]
    for job_id in job_ids:
        sections.extend(
            [
                f"[jobs.{job_id}]",
                f'name = "{job_id}"',
                "workers = 1",
                "",
            ]
        )
    cfg_path = root / "appsec-review.toml"
    cfg_path.write_text("\n".join(sections) + "\n" + build_capture_toml(), encoding="utf-8")
    return cfg_path


def test_registry_validates_artifact_contracts_and_derives_dag() -> None:
    art_a = Artifact("job_alpha", "findings", "*.jsonl", kind="jsonl")
    art_b = Artifact("job_beta", "filtered", "summary.json", kind="json")
    wrong_owner = Artifact("job_other", "bad", "*", kind="file")
    dup_one = Artifact("job_alpha", "dup", "a.json", kind="json")
    dup_two = Artifact("job_alpha", "dup", "b.json", kind="json")

    with pytest.raises(ValueError, match="job_alpha"):
        validate_job_artifacts(Job("job_alpha", "alpha", lambda _ctx: {}, produces=(wrong_owner,)))

    with pytest.raises(ValueError, match="duplicate"):
        validate_job_artifacts(
            Job("job_alpha", "alpha", lambda _ctx: {}, produces=(dup_one, dup_two))
        )

    reg = JobRegistry()
    reg.register_job(Job("job_gate", "gate", lambda _ctx: {}))
    reg.register_job(
        Job(
            "job_alpha",
            "alpha",
            lambda _ctx: {},
            produces=(art_a,),
            schedule_after=("job_gate",),
        )
    )
    reg.register_job(
        Job(
            "job_beta",
            "beta",
            lambda _ctx: {},
            produces=(art_b,),
            consumes=(art_a,),
        )
    )
    jobs = reg.validate_contracts()
    deps = graph_dependencies(jobs)
    assert deps["job_gate"] == ()
    assert deps["job_alpha"] == ("job_gate",)
    assert deps["job_beta"] == ("job_alpha",)

    # Undeclared consumer artifact is rejected.
    ghost = Artifact("job_alpha", "undeclared", "*.json", kind="json")
    bad_consumer = Job("job_gamma", "gamma", lambda _ctx: {}, consumes=(ghost,))
    with pytest.raises(ValueError, match="undeclared"):
        validate_registry_contracts((*jobs, bad_consumer))

    # Dependency cycle is rejected.
    cyc_x = Artifact("job_x", "out_x", "*.json", kind="json")
    cyc_y = Artifact("job_y", "out_y", "*.json", kind="json")
    with pytest.raises(ValueError, match="cycle"):
        validate_registry_contracts(
            (
                Job("job_x", "x", lambda _ctx: {}, produces=(cyc_x,), consumes=(cyc_y,)),
                Job("job_y", "y", lambda _ctx: {}, produces=(cyc_y,), consumes=(cyc_x,)),
            )
        )


def test_atomic_symlink_flip_sealing_and_crash_safety(tmp_path: Path) -> None:
    art = Artifact("job_producer", "payload", "report.json", kind="json")
    cfg = load_config(_write_test_config(tmp_path, ("job_producer",)))
    runner = JobRunner(cfg)
    version = {"n": 1, "fail": False}

    def run_producer(ctx):
        ctx = getattr(ctx, 'job', ctx)
        step_scratch = ctx.step_dir("scan", "step_one")
        (step_scratch / "trace.log").write_text(f"v={version['n']}\n", encoding="utf-8")
        ctx.write_json(art, "report.json", {"version": version["n"]})
        if version["fail"]:
            raise RuntimeError("simulated mid-attempt crash")
        return {"items_count": version["n"]}

    job = Job(
        "job_producer",
        "producer",
        run_producer,
        produces=(art,),
        units=(Unit("step_one.scan", run_producer),),
    )

    try:
        run_id, run_root = runner.runs.create(datetime(2026, 12, 5, tzinfo=timezone.utc))
        out1 = runner.run(job, run_id=run_id, now=datetime(2026, 12, 5, tzinfo=timezone.utc))
        assert out1["status"]["status"] == "SUCCEEDED"
        assert (run_root / "run.json").is_file()

        current_1 = resolve_current_attempt(run_root, "job_producer", "default")
        assert current_1 is not None and current_1.name == "attempt_0001"
        published = run_root / "jobs" / "job_producer" / "default" / "current" / "out" / "payload" / "report.json"
        assert published.is_file()
        mode = stat.S_IMODE(published.stat().st_mode)
        assert (mode & 0o222) == 0, f"expected read-only sealed file, got {oct(mode)}"

        status_1 = read_instance_status(run_root, "job_producer", "default")
        assert status_1 is not None
        assert status_1["terminal_status"] == "SUCCEEDED"
        assert (current_1 / "status.json").stat().st_size < MAX_STATUS_JSON_BYTES

        # Attempt 2 crashes: current MUST stay pointed at attempt_0001!
        version["n"] = 2
        version["fail"] = True
        with pytest.raises(RuntimeError, match="simulated mid-attempt crash|partial failure"):
            runner.run(
                job,
                run_id=run_id,
                now=datetime(2026, 12, 5, tzinfo=timezone.utc),
            )
        current_after_crash = resolve_current_attempt(run_root, "job_producer", "default")
        assert current_after_crash is not None and current_after_crash.name == "attempt_0001"
        assert (run_root / "jobs" / "job_producer" / "default" / "attempt_0002").is_dir()
        resolved = resolve_artifact_inputs(run_root, art)
        assert len(resolved) == 1 and resolved[0].read_json() == {"version": 1}

        # Attempt 3 succeeds: current flips atomically to attempt_0003 while keeping 0001 & 0002.
        version["n"] = 3
        version["fail"] = False
        out3 = runner.run(
            job,
            run_id=run_id,
            now=datetime(2026, 12, 5, tzinfo=timezone.utc),
        )
        assert out3["status"]["status"] == "SUCCEEDED"
        current_3 = resolve_current_attempt(run_root, "job_producer", "default")
        assert current_3 is not None and current_3.name == "attempt_0003"
        resolved_3 = resolve_artifact_inputs(run_root, art)
        assert len(resolved_3) == 1 and resolved_3[0].read_json() == {"version": 3}
        assert (run_root / "jobs" / "job_producer" / "default" / "attempt_0001").is_dir()
        assert (run_root / "jobs" / "job_producer" / "default" / "attempt_0002").is_dir()
    finally:
        unseal_tree(tmp_path)


def test_multi_instance_fan_out_and_fan_in_150_projects(tmp_path: Path) -> None:
    json_art = Artifact("job_multi", "meta", "*.json", kind="json")
    jsonl_art = Artifact("job_multi", "findings", "*.jsonl", kind="jsonl")
    sqlite_art = Artifact("job_multi", "index", "shard.sqlite", kind="sqlite")
    dir_art = Artifact("job_multi", "codeql_db", ".", kind="dir")
    opt_art = Artifact("job_unused", "extra", "*.txt", kind="file", optional=True)
    req_missing = Artifact("job_unused", "required_missing", "*.txt", kind="file", optional=False)
    summary_art = Artifact("job_consumer", "summary", "roll_up.json", kind="json")

    cfg = load_config(_write_test_config(tmp_path, ("job_multi", "job_consumer")))
    runner = JobRunner(cfg)
    run_id, run_root = runner.runs.create(datetime(2026, 12, 5, tzinfo=timezone.utc))

    # Zero completed instances: optional -> [], required -> FileNotFoundError.
    assert resolve_artifact_inputs(run_root, opt_art) == []
    with pytest.raises(FileNotFoundError):
        resolve_artifact_inputs(run_root, req_missing)

    def produce_150(ctx):
        ctx = getattr(ctx, 'job', ctx)
        for idx in range(150):
            inst = f"proj_{idx:03d}"
            ctx.write_json(json_art, "info.json", {"idx": idx, "inst": inst}, instance=inst)
            ctx.write_jsonl(
                jsonl_art,
                "rows.jsonl",
                [{"idx": idx, "finding": f"F-{idx}"}],
                instance=inst,
            )
            clump = ctx.output_dir(dir_art, instance=inst)
            (clump / "db-cpp").mkdir(parents=True, exist_ok=True)
            (clump / "db-cpp" / "codeql-database.yml").write_text(
                f"primaryLanguage: cpp\nproject: {inst}\n",
                encoding="utf-8",
            )
            if idx < 5:
                db_path = ctx.open_sqlite_output(sqlite_art, "shard.sqlite", instance=inst)
                conn = sqlite3.connect(db_path)
                try:
                    conn.execute("CREATE TABLE items (inst TEXT, idx INTEGER)")
                    conn.execute("INSERT INTO items VALUES (?, ?)", (inst, idx))
                    conn.commit()
                finally:
                    conn.close()
        # Also write default instance status cleanly via return dict
        ctx.write_json(json_art, "info.json", {"idx": -1, "inst": "default"}, instance="default")
        return {"instances_count": 151}

    observed: dict[str, object] = {}

    def consume_all(ctx):
        ctx = getattr(ctx, 'job', ctx)
        json_items = ctx.read_json_inputs(json_art)
        jsonl_rows = list(ctx.iter_jsonl_inputs(jsonl_art))
        dir_clumps = ctx.dir_inputs(dir_art)
        opt_items = ctx.inputs(opt_art)
        sqlite_rows = []
        for item in ctx.sqlite_inputs(sqlite_art):
            conn = item.connect_sqlite()
            try:
                row = conn.execute("SELECT inst, idx FROM items").fetchone()
                sqlite_rows.append((item.instance, row[0], row[1]))
            finally:
                conn.close()
        observed["json_instances"] = [inst for inst, _ in json_items]
        observed["jsonl_count"] = len(jsonl_rows)
        observed["dir_count"] = len(dir_clumps)
        observed["dir_first_yml"] = (dir_clumps[0].path / "db-cpp" / "codeql-database.yml").is_file()
        observed["opt_count"] = len(opt_items)
        observed["sqlite_rows"] = sqlite_rows
        ctx.write_json(summary_art, "roll_up.json", {"projects": len(dir_clumps)})
        return {"projects_count": len(dir_clumps)}

    job_prod = Job(
        "job_multi",
        "multi",
        produce_150,
        produces=(json_art, jsonl_art, sqlite_art, dir_art),
        units=(Unit("emit.all", produce_150),),
    )
    job_cons = Job(
        "job_consumer",
        "consumer",
        consume_all,
        produces=(summary_art,),
        consumes=(json_art, jsonl_art, sqlite_art, dir_art, opt_art),
        units=(Unit("read.all", consume_all),),
    )

    try:
        runner.run(job_prod, run_id=run_id, now=datetime(2026, 12, 5, tzinfo=timezone.utc))
        runner.run(job_cons, run_id=run_id, now=datetime(2026, 12, 5, tzinfo=timezone.utc))

        expected_proj = [f"proj_{i:03d}" for i in range(150)]
        assert observed["json_instances"] == sorted(["default", *expected_proj])
        assert observed["jsonl_count"] == 150
        assert observed["dir_count"] == 150
        assert observed["dir_first_yml"] is True
        assert observed["opt_count"] == 0
        assert observed["sqlite_rows"] == [(f"proj_{i:03d}", f"proj_{i:03d}", i) for i in range(5)]
    finally:
        unseal_tree(tmp_path)


def test_streaming_100k_gaps_fast_and_bounded_status_json(tmp_path: Path) -> None:
    art = Artifact("job_gap_heavy", "out_data", "done.json", kind="json")
    cfg = load_config(_write_test_config(tmp_path, ("job_gap_heavy",)))
    runner = JobRunner(cfg)
    run_id, run_root = runner.runs.create(datetime(2026, 12, 5, tzinfo=timezone.utc))

    def emit_many_gaps(ctx):
        ctx = getattr(ctx, 'job', ctx)
        for i in range(100_000):
            ctx.record_gap(f"unparsed macro in unit {i}", unit_id="parse.tu", scope_id=f"tu_{i % 64}")
        ctx.write_json(art, "done.json", {"ok": True})
        return {"processed_count": 100_000}

    job = Job(
        "job_gap_heavy",
        "gap_heavy",
        emit_many_gaps,
        produces=(art,),
        units=(Unit("parse.tu", emit_many_gaps),),
    )

    try:
        t0 = time.monotonic()
        outcome = runner.run(job, run_id=run_id, now=datetime(2026, 12, 5, tzinfo=timezone.utc))
        elapsed = time.monotonic() - t0
        assert elapsed < 8.0, f"100k streaming gaps took {elapsed:.2f}s (>8s)"
        assert outcome["status"]["status"] == "COMPLETED_WITH_GAPS"

        current_dir = resolve_current_attempt(run_root, "job_gap_heavy", "default")
        assert current_dir is not None
        status_bytes = (current_dir / "status.json").stat().st_size
        assert status_bytes < MAX_STATUS_JSON_BYTES
        status = read_instance_status(run_root, "job_gap_heavy", "default")
        assert status is not None and status["gap_count"] == 100_000

        streamed_count = sum(1 for _ in iter_instance_gaps(current_dir))
        assert streamed_count == 100_000
    finally:
        unseal_tree(tmp_path)


def test_topological_restart_invalidates_descendants_and_preserves_upstreams(tmp_path: Path) -> None:
    art_a = Artifact("job_a", "a_out", "a.json", kind="json")
    art_b = Artifact("job_b", "b_out", "b.json", kind="json")
    art_c = Artifact("job_c", "c_out", "c.json", kind="json")
    art_side = Artifact("job_side", "side_out", "side.json", kind="json")

    job_ids = ("job_a", "job_b", "job_c", "job_d", "job_side")
    cfg = load_config(_write_test_config(tmp_path, job_ids))

    runs: dict[str, int] = {jid: 0 for jid in job_ids}

    def make_handler(jid: str, prod: Artifact | None, cons: tuple[Artifact, ...]):
        def _run(ctx):
            runs[jid] += 1
            upstream_vals = [ctx.read_json_inputs(c)[0][1]["seq"] for c in cons]
            seq = runs[jid] + sum(upstream_vals)
            if prod is not None:
                ctx.write_json(prod, f"{jid.removeprefix('job_')}.json", {"seq": seq})
            return {"seq_count": seq}

        return _run

    jobs = (
        Job("job_a", "a", make_handler("job_a", art_a, ()), produces=(art_a,)),
        Job("job_side", "side", make_handler("job_side", art_side, (art_a,)), produces=(art_side,), consumes=(art_a,)),
        Job("job_b", "b", make_handler("job_b", art_b, (art_a,)), produces=(art_b,), consumes=(art_a,)),
        Job("job_c", "c", make_handler("job_c", art_c, (art_b,)), produces=(art_c,), consumes=(art_b,)),
        Job("job_d", "d", make_handler("job_d", None, (art_c,)), consumes=(art_c,)),
    )

    try:
        executor = GraphRunner(cfg, jobs)
        first = executor.run(now=datetime(2026, 12, 5, tzinfo=timezone.utc))
        run_id = first["run_id"]
        assert first["status"] == "SUCCEEDED"
        assert runs == {"job_a": 1, "job_b": 1, "job_c": 1, "job_d": 1, "job_side": 1}

        run_root = tmp_path / "runs" / run_id
        deps = graph_dependencies(jobs)
        prep = prepare_topological_restart(run_root, "job_b", deps)
        assert set(prep["invalidated_jobs"]) == {"job_b", "job_c", "job_d"}
        assert set(prep["preserved_upstreams"]) == {"job_a", "job_side"}

        # job_b, job_c, job_d have current unlinked, while attempt_0001 forensics remain on disk!
        for jid in ("job_b", "job_c", "job_d"):
            assert resolve_current_attempt(run_root, jid, "default") is None
            assert (run_root / "jobs" / jid / "default" / "attempt_0001").is_dir()
        for jid in ("job_a", "job_side"):
            curr = resolve_current_attempt(run_root, jid, "default")
            assert curr is not None and curr.name == "attempt_0001"

        # Re-running the graph with restart_from_job="job_b" reuses job_a & job_side and re-runs b->c->d into attempt_0002!
        second = executor.run(
            run_id=run_id,
            restart_from_job="job_b",
            now=datetime(2026, 12, 5, tzinfo=timezone.utc),
        )
        assert second["status"] == "SUCCEEDED"
        assert runs == {"job_a": 1, "job_b": 2, "job_c": 2, "job_d": 2, "job_side": 1}
        for jid in ("job_b", "job_c", "job_d"):
            curr = resolve_current_attempt(run_root, jid, "default")
            assert curr is not None and curr.name == "attempt_0002"
    finally:
        unseal_tree(tmp_path)


RECEIPT = {"path": "data/receipts/one.json", "sha256": "a" * 64, "size_bytes": 7}


@pytest.mark.parametrize("given, kept", [
    ([RECEIPT], [RECEIPT]),
    ((artifact_reference_from_mapping(RECEIPT),), [RECEIPT]),
    ([{**RECEIPT, "path": "../one.json"}, RECEIPT, {**RECEIPT, "sha256": "short"}, "one.json", {"path": "one.json"}, None],
     [RECEIPT]),
    ([], []), (None, []), (RECEIPT, []), ("one.json", []), (7, []),
], ids=["valid", "record", "some-invalid", "empty", "none", "not-in-a-list", "text", "number"])
def test_a_gap_keeps_its_valid_evidence_references_and_its_identity(tmp_path: Path, given: object, kept: list) -> None:
    gap = producer_gap(GapCode.PRODUCER_FAILED, "the provider refused", unit_id="unit.task", scope_id="cell-1")
    writer = GapStreamWriter(tmp_path / "gaps.jsonl", job_id="job_alpha")
    writer.write({**gap, "evidence_refs": given})
    writer.write({"reason": "without an id of its own", "evidence_refs": given})
    writer.write({"reason": "without an id of its own"})
    writer.close()

    first, second = iter_instance_gaps(tmp_path)
    assert first.as_dict() == {**gap, "evidence_refs": kept}
    assert second.as_dict()["evidence_refs"] == kept
