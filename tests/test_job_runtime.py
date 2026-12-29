from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3

import pytest

from appsec_review.config import load_config
from appsec_review.observability import PipelineLog
from appsec_review.runtime import Job, JobRunner, Unit, UnitExecutor, oom_guard, units
from appsec_review.runtime.artifacts import (
    INSTANCE_STATUS_SCHEMA,
    Artifact,
    read_instance_status,
    resolve_current_attempt,
    unit_step_dir,
)
from appsec_review.runtime.contracts import TargetAccess
from appsec_review.runtime.launch import complete
from appsec_review.runtime.resume import ResumePlanner
from appsec_review.runtime.runner import _materialize_retrieval_manifest
from appsec_review.storage import atomic_json, file_sha256
from tests.capture_fakes import build_capture_toml


def write_config(root: Path) -> Path:
    path = root / "appsec-review.toml"
    path.write_text(
        """
[runtime]
runs_dir = "runs"
data_dir = "data"

[jobs.job_fixture]
name = "fixture"
workers = 1
""".strip() + "\n\n" + build_capture_toml(),
        encoding="utf-8",
    )
    return path


def test_job_composes_validators_around_handler(tmp_path: Path) -> None:
    calls: list[str] = []

    def pre(context, result):
        assert result is None
        calls.append("pre")

    def handler(context):
        calls.append("handler")
        return {"value": 7}

    def post(context, result):
        assert result["outputs"]["work.only"] == {"value": 7}
        calls.append("post")

    job = Job("job_fixture", "fixture", handler, input_validators=(pre,), output_validators=(post,), units=(Unit("work.only", handler),))
    outcome = JobRunner(load_config(write_config(tmp_path))).run(
        job,
        now=datetime(2026, 10, 8, tzinfo=timezone.utc),
    )

    assert calls == ["pre", "handler", "post"]
    assert outcome["status"]["status"] == "SUCCEEDED"
    assert outcome["status"]["run_id"] == "2026-10-08-0001"
    run_root = tmp_path / "runs" / "2026-10-08-0001"
    configuration = run_root / "data" / "configuration"
    assert (configuration / "appsec-review.toml").read_bytes() == (tmp_path / "appsec-review.toml").read_bytes()
    manifest = json.loads((configuration / "manifest.json").read_text(encoding="utf-8"))
    resolved = configuration / "resolved.json"
    assert manifest["schema"] == "appsec-review/run-configuration/3"
    assert manifest["source_sha256"]
    assert resolved.read_bytes() == load_config(tmp_path / "appsec-review.toml").resolved_json
    assert manifest["resolved_sha256"] == hashlib.sha256(resolved.read_bytes()).hexdigest()
    assert resolve_current_attempt(run_root, "job_fixture", "default") == Path(outcome["attempt_root"])


def test_specialized_manifest_does_not_replace_global_retrieval_manifest(tmp_path: Path) -> None:
    config = load_config(write_config(tmp_path))
    runner = JobRunner(config)

    index_manifest_art = Artifact("job_review_data_indexing", "index_manifest", "index-manifest.json")
    specialized_art = Artifact("job_fixture", "specialized_manifest", "specialized.json")

    def produce_indexing(ctx):
        ctx.write_json(
            index_manifest_art,
            "index-manifest.json",
            {
                "schema": "appsec-review/index-manifest/1",
                "run_id": ctx.run_id,
                "target_snapshot": "snap-1",
                "indexes": [],
            },
        )
        return {"terminal_status": "SUCCEEDED"}

    def produce_specialized(ctx):
        ctx.write_json(
            specialized_art,
            "specialized.json",
            {"schema": "appsec-review/owasp-index-manifest/1"},
        )
        return {"terminal_status": "SUCCEEDED"}

    idx_outcome = runner.run(
        Job("job_review_data_indexing", "indexing", produce_indexing, produces=(index_manifest_art,)),
        now=datetime(2026, 10, 8, tzinfo=timezone.utc),
    )
    run_id = idx_outcome["run_id"]
    run_root = tmp_path / "runs" / run_id
    runner.run(
        Job("job_fixture", "fixture", produce_specialized, produces=(specialized_art,)),
        run_id=run_id,
    )

    attempt_root = tmp_path / "consumer_attempt"
    attempt_root.mkdir()
    selected_path, selected_sha, snap = _materialize_retrieval_manifest(
        run_root=run_root,
        attempt_root=attempt_root,
        run_id=run_id,
        source_fingerprint="none",
        target_root=None,
        consumes=(index_manifest_art, specialized_art),
    )
    expected_manifest = (
        run_root / "jobs/job_review_data_indexing/default/current/out/index_manifest/index-manifest.json"
    ).resolve()
    assert selected_path is not None
    assert selected_path.resolve() == expected_manifest
    assert selected_sha == hashlib.sha256(expected_manifest.read_bytes()).hexdigest()
    assert snap == "snap-1"

    none_path, none_sha, _ = _materialize_retrieval_manifest(
        run_root=run_root,
        attempt_root=attempt_root,
        run_id=run_id,
        source_fingerprint="none",
        target_root=None,
        consumes=(specialized_art,),
    )
    assert none_path is None and none_sha is None


def test_failed_job_has_a_terminal_receipt(tmp_path: Path) -> None:
    def fail(context):
        raise RuntimeError("expected failure")

    job = Job("job_fixture", "fixture", fail, units=(Unit("work.only", fail),))
    runner = JobRunner(load_config(write_config(tmp_path)))
    with pytest.raises(RuntimeError, match="expected failure"):
        runner.run(job, now=datetime(2026, 10, 8, tzinfo=timezone.utc))

    status_path = next((tmp_path / "runs").glob("*/jobs/job_fixture/default/attempt_*/status.json"))
    status = json.loads(status_path.read_text(encoding="utf-8"))
    assert status["schema"] == INSTANCE_STATUS_SCHEMA
    assert status["terminal_status"] == "FAILED"
    assert status["error"]["type"] == "RuntimeError"
    assert not (status_path.parent.parent / "current").exists()


def test_failed_attempt_replay_completes_interrupted_finalization_without_rewriting_diagnostics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import appsec_review.runtime.runner as runner_mod

    runner = JobRunner(load_config(write_config(tmp_path)))
    job = Job("job_fixture", "fixture", lambda _: {}, units=(Unit("work.only", lambda _: {}),))
    claim = runner.begin_attempt(job)
    context = runner._context(job, claim)
    calls = 0
    original_write = runner_mod.write_instance_status

    def interrupt(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise OSError("interrupted failure finalization")
        return original_write(*args, **kwargs)

    monkeypatch.setattr(runner_mod, "write_instance_status", interrupt)
    with pytest.raises(OSError, match="interrupted"):
        runner.fail_attempt(job, claim, LookupError("original"))
    trace_path = context.attempt_root / "logs" / "traceback.txt"
    trace_before = trace_path.read_bytes()
    assert b"LookupError: original" in trace_before

    runner.fail_attempt(job, claim, ValueError("replay must preserve original traceback"))
    assert trace_path.read_bytes() == trace_before
    status = json.loads((context.attempt_root / "status.json").read_text(encoding="utf-8"))
    assert status["terminal_status"] == "FAILED"
    assert not (context.attempt_root.parent / "current").exists()
    records, partial = PipelineLog(context.run_root).read()
    assert not partial
    assert any(record["event_type"] == "JOB_FAILED" for record in records)


def test_attempt_publication_and_failure_never_rebuild_run_wide_metrics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from appsec_review.observability import telemetry

    def refuse(run_root):
        raise AssertionError("attempt publication rebuilt run-wide metrics")

    monkeypatch.setattr(telemetry, "aggregate_run_metrics", refuse)
    runner = JobRunner(load_config(write_config(tmp_path)))
    accepted = runner.run(
        Job("job_fixture", "fixture", lambda _: {}, units=(Unit("work.only", lambda _: {}),))
    )
    run_id = accepted["status"]["run_id"]

    def fail(_):
        raise RuntimeError("expected failure")

    with pytest.raises(RuntimeError, match="expected failure"):
        runner.run(
            Job("job_fixture", "fixture", lambda _: {}, units=(Unit("work.only", fail),)),
            run_id=run_id,
        )
    run_root = tmp_path / "runs" / run_id
    assert resolve_current_attempt(run_root, "job_fixture", "default") == Path(accepted["attempt_root"])
    assert not (run_root / "data/telemetry/summary.json").exists()


def test_split_failures_preserve_accepted_current_symlink_and_reject_finalize(tmp_path: Path) -> None:
    def fail(unit):
        raise LookupError(unit.unit_id)

    runner = JobRunner(load_config(write_config(tmp_path)))
    good = Job(
        "job_fixture",
        "fixture",
        lambda _: {},
        units=(Unit("work.first", lambda _: {"terminal_status": "SUCCEEDED"}),),
    )
    accepted = runner.run(good)
    accepted_attempt = Path(accepted["attempt_root"])
    run_root = accepted_attempt.parents[3]
    assert resolve_current_attempt(run_root, "job_fixture", "default") == accepted_attempt

    job = Job(
        "job_fixture",
        "fixture",
        fail,
        units=(Unit("work.first", fail), Unit("work.second", fail)),
    )
    claim = runner.begin_attempt(job, run_id=accepted["status"]["run_id"])

    def execute(unit):
        with pytest.raises(LookupError, match=unit.unit_id):
            runner.execute_or_reuse_unit(job, claim, unit.unit_id)

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(execute, job.units))

    attempt = run_root / claim["attempt_path"]
    assert all(
        json.loads((unit_step_dir(attempt, uid) / "status.json").read_bytes())["status"] == "FAILED"
        for uid in ("work.first", "work.second")
    )
    with pytest.raises(ValueError, match="unit has no terminal receipt"):
        runner.finalize_attempt(job, claim)
    assert json.loads((attempt / "status.json").read_bytes())["terminal_status"] == "FAILED"
    assert resolve_current_attempt(run_root, "job_fixture", "default") == accepted_attempt
    events, _ = PipelineLog(run_root).read()
    failed = [event for event in events if event["attempt_id"] == claim["attempt_id"]]
    assert sum(event["event_type"] == "JOB_FAILED" for event in failed) == 1


def test_failed_input_validator_records_terminal_without_executing_unit(tmp_path: Path) -> None:
    def reject_inputs(_ctx, _res):
        raise ValueError("missing required upstream input")

    def forbidden(_unit):
        pytest.fail("invalid upstream reached unit execution")

    job = Job(
        "job_fixture",
        "fixture",
        forbidden,
        input_validators=(reject_inputs,),
        units=(Unit("work.only", forbidden),),
    )
    runner = JobRunner(load_config(write_config(tmp_path)))
    with pytest.raises(ValueError, match="missing required upstream input"):
        runner.begin_attempt(job)
    attempt = next((tmp_path / "runs").glob("*/jobs/job_fixture/default/attempt_0001"))
    assert json.loads((attempt / "status.json").read_text(encoding="utf-8"))["terminal_status"] == "FAILED"
    assert not (attempt / "only" / "work").exists()
    assert not (attempt.parent / "current").exists()


def test_unit_executor_attempts_independent_branch_and_skips_only_dependents(tmp_path: Path) -> None:
    calls: list[str] = []

    def fail(context):
        calls.append(context.unit_id)
        raise RuntimeError("branch failure")

    def succeed(context):
        calls.append(context.unit_id)
        return {"ok": True}

    units = (
        Unit("first.fetch", fail),
        Unit("second.fetch", succeed),
        Unit("first.publish", succeed, ("first.fetch",)),
        Unit("second.publish", succeed, ("second.fetch",)),
    )
    runner = JobRunner(load_config(write_config(tmp_path)))
    with pytest.raises(RuntimeError, match="branch failure"):
        runner.run(
            Job("job_fixture", "fixture", UnitExecutor(units).execute, units=units),
            now=datetime(2026, 10, 8, tzinfo=timezone.utc),
        )

    attempt = next((tmp_path / "runs").glob("*/jobs/job_fixture/default/attempt_0001"))

    def receipt(unit_id: str) -> dict | None:
        path = unit_step_dir(attempt, unit_id) / "status.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None

    assert calls == ["first.fetch", "second.fetch", "second.publish"]
    assert receipt("first.fetch")["status"] == "FAILED"
    assert receipt("first.publish") is None
    assert receipt("second.publish")["status"] == "SUCCEEDED"
    assert json.loads((attempt / "status.json").read_text(encoding="utf-8"))["terminal_status"] == "FAILED"


@pytest.mark.parametrize("same_snapshot", (True, False), ids=("same_snapshot", "changed_snapshot"))
def test_resume_planner_and_runner_reuse_current_attempt_when_snapshot_and_config_match(
    tmp_path: Path, same_snapshot: bool,
) -> None:
    path = write_config(tmp_path)
    target = tmp_path / "target"
    target.mkdir()
    config = load_config(path)
    calls: list[str] = []
    art = Artifact("job_fixture", "fixture_out", "fixture.json")

    def produce(unit):
        calls.append(unit.job.attempt_id)
        unit.job.write_json(art, "fixture.json", {"value": 7})
        return {"terminal_status": "SUCCEEDED"}

    job = Job(
        "job_fixture",
        "fixture",
        produce,
        units=(Unit("work.only", produce),),
        produces=(art,),
        target_access=TargetAccess.CHECKOUT,
    )
    first = JobRunner(config).run(
        job,
        now=datetime(2026, 10, 8, tzinfo=timezone.utc),
        target_root=target,
        source_fingerprint="snap-1",
    )
    run_id = first["status"]["run_id"]
    run_root = config.runtime.runs_dir / run_id
    original_claim_path = Path(first["attempt_root"]) / "claim.json"
    original_claim_bytes = original_claim_path.read_bytes()
    configuration_path = run_root / "data/configuration/resolved.json"
    configuration_bytes = configuration_path.read_bytes()

    next_fp = "snap-1" if same_snapshot else "snap-2"
    reasons, attempt_id = ResumePlanner(
        config, run_root, (job,), next_fp, target_root=target
    ).accepted(job)
    assert reasons == (() if same_snapshot else ("target fingerprint identity changed",))
    assert attempt_id == first["attempt_id"]

    runner = JobRunner(config)
    claim = runner.begin_or_reuse_attempt(
        job,
        run_id=run_id,
        target_root=target,
        source_fingerprint=next_fp,
    )
    assert bool(claim.get("reused")) is same_snapshot
    second = complete(runner, job, claim)
    assert second["status"]["status"] == "SUCCEEDED"
    assert len(calls) == (1 if same_snapshot else 2)
    assert (second["attempt_id"] == first["attempt_id"]) is same_snapshot
    assert original_claim_path.read_bytes() == original_claim_bytes
    assert configuration_path.read_bytes() == configuration_bytes


@pytest.mark.parametrize("name", ("status.json", "result.json"))
def test_finalize_rejects_missing_unit_terminal_receipts(tmp_path: Path, name: str) -> None:
    def produce(_unit):
        return {"value": 7}

    job = Job("job_fixture", "fixture", produce, units=(Unit("work.only", produce),))
    runner = JobRunner(load_config(write_config(tmp_path)))
    claim = runner.begin_attempt(job, now=datetime(2026, 10, 8, tzinfo=timezone.utc))
    runner.execute_or_reuse_unit(job, claim, "work.only")
    attempt = runner._context(job, claim).attempt_root
    (unit_step_dir(attempt, "work.only") / name).unlink()

    with pytest.raises(ValueError, match="unit has no terminal receipt"):
        runner.finalize_attempt(job, claim)
    assert read_instance_status(attempt.parents[3], "job_fixture", "default") is None
    assert not (attempt.parent / "current").exists()


RUNTIME_IDENTITY_JOBS = (
    "job_ci_configuration_analysis",
    "job_evidence_collection",
    "job_review_prioritization",
    "job_source_history_analysis",
)


@pytest.mark.parametrize("job_id", RUNTIME_IDENTITY_JOBS)
def test_runtime_identity_is_resolved_from_release_manifest_without_payload_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, job_id: str,
) -> None:
    from appsec_review.config.assurance import ComponentReleases
    from appsec_review.runtime.registry import builtin_registry
    from tests.release_support import write_release

    repository = tmp_path / "repo"
    repository.mkdir()
    write_release(repository, (job_id,))
    job = builtin_registry().build(job_id)
    assert job.runtime_identity is None
    empty = tmp_path / "empty-root"
    empty.mkdir()
    releases = ComponentReleases({"platform": "fixture-platform/1", "validation": "fixture-validation/1"})

    original_open = Path.open

    def no_payload_read(path, *args, **kwargs):
        assert path.name == "implementation-release.json", "job identity attempted to read supplied payloads"
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", no_payload_read)
    monkeypatch.delenv("APPSEC_REVIEW_CONFIG", raising=False)
    monkeypatch.chdir(repository)
    expected = job.identities(repository, releases)
    assert len(expected["implementation"]) == len(expected["validation"]) == 64
    assert expected["schema"] == job.schema_identity
    monkeypatch.chdir(tmp_path)
    assert job.identities(repository, releases) == expected
    assert job.identities(empty, releases)["implementation"] == "undeclared"
    assert job.identities(empty)["implementation"] == "undeclared"
    assert job.identities(empty)["validation"] == "undeclared"
    assert (
        job.identities(repository, ComponentReleases({**releases.view(), job_id: "fixture-job/2"}))["implementation"]
        != expected["implementation"]
    )


def test_builtin_job_construction_does_not_discover_or_read_platform_source(tmp_path, monkeypatch):
    from appsec_review.config.assurance import ComponentReleases
    from appsec_review.runtime.registry import builtin_registry
    from tests.release_support import write_release

    root = Path(__file__).resolve().parents[1]
    supplied = tuple(root / name for name in ("src", "containers", "rules", ".venv"))
    registry = builtin_registry()
    write_release(tmp_path, registry.job_ids())
    releases = ComponentReleases({"platform": "fixture/1", "validation": "fixture/1"})
    original_glob, original_rglob, original_open = Path.glob, Path.rglob, Path.open

    def is_supplied(path):
        return any(path.resolve().is_relative_to(directory) for directory in supplied)

    def glob(path, *args, **kwargs):
        assert not is_supplied(path), f"job construction discovered platform files: {path}"
        return original_glob(path, *args, **kwargs)

    def rglob(path, *args, **kwargs):
        assert not is_supplied(path), f"job construction traversed platform files: {path}"
        return original_rglob(path, *args, **kwargs)

    def open_file(path, *args, **kwargs):
        if path.suffix in {".py", ".ql", ".qll"} or path.name == "Dockerfile":
            assert not is_supplied(path), f"job construction read a platform payload: {path}"
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "glob", glob)
    monkeypatch.setattr(Path, "rglob", rglob)
    monkeypatch.setattr(Path, "open", open_file)
    for job_id in registry.job_ids():
        job = registry.build(job_id)
        assert job.runtime_identity is None
        identity = job.identities(tmp_path, releases)
        assert identity["schema"] == job.schema_identity
        assert len(identity["implementation"]) == len(identity["validation"]) == 64


def test_begin_attempt_materializes_sqlite_retrieval_manifest_and_tracks_upstream_attempts(
    tmp_path: Path,
) -> None:
    path = write_config(tmp_path)
    with path.open("a", encoding="utf-8") as stream:
        stream.write(
            '\n[jobs.job_consumer]\nname = "consumer"\nworkers = 1\n'
        )
    config = load_config(path)
    runner = JobRunner(config)

    sqlite_art = Artifact("job_fixture", "obs_index", "index.sqlite", kind="sqlite")

    def produce(unit):
        db_path = unit.job.open_sqlite_output(sqlite_art, "index.sqlite")
        conn = sqlite3.connect(db_path)
        try:
            conn.execute("CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT)")
            conn.executemany(
                "INSERT INTO metadata (key, value) VALUES (?, ?)",
                [
                    ("name", "observations"),
                    ("schema", "appsec-review/retrieval-index/2"),
                    ("fingerprint", "f" * 64),
                    ("shard_id", "default"),
                    ("target_snapshot", "snap-sqlite"),
                ],
            )
            conn.commit()
        finally:
            conn.close()
        return {"terminal_status": "SUCCEEDED"}

    producer = Job("job_fixture", "fixture", produce, units=(Unit("work.only", produce),), produces=(sqlite_art,))
    produced = runner.run(producer, now=datetime(2026, 10, 8, tzinfo=timezone.utc))
    run_id = produced["run_id"]

    consumer = Job(
        "job_consumer",
        "consumer",
        lambda _u: {"terminal_status": "SUCCEEDED"},
        units=(Unit("work.only", lambda _u: {"terminal_status": "SUCCEEDED"}),),
        consumes=(sqlite_art,),
        target_access=TargetAccess.ACCEPTED_EVIDENCE,
    )
    claim = runner.begin_attempt(consumer, run_id=run_id, now=datetime(2026, 10, 8, tzinfo=timezone.utc))
    assert claim["upstream_attempts"] == {"job_fixture": {"default": produced["attempt_id"]}}
    assert claim["evidence_target_snapshot"] == "snap-sqlite"
    assert "input_manifest_path" in claim
    outcome = complete(runner, consumer, claim)
    assert outcome["status"]["status"] == "SUCCEEDED"


def test_persisted_unit_lazily_decodes_only_requested_direct_dependencies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = JobRunner(load_config(write_config(tmp_path)))

    def run_u1(_unit):
        return {
            "terminal_status": "SUCCEEDED",
            "marker": "U1_UNUSED_DIRECT_DEP",
            "blob": "x" * 65536,
        }

    def run_u2(_unit):
        return {
            "terminal_status": "SUCCEEDED",
            "marker": "U2_USED_DIRECT_DEP",
            "summary": 65537,
        }

    def run_side(_unit):
        return {"terminal_status": "SUCCEEDED", "side": 99}

    def run_u4(unit):
        assert list(unit.outputs) == ["s1.u1", "s2.u2"]
        assert len(unit.outputs) == 2
        assert set(unit.outputs.keys()) == {"s1.u1", "s2.u2"}
        assert "side.other" not in unit.outputs
        assert unit.outputs.get("side.other") is None
        with pytest.raises(KeyError, match=r"unit output is unavailable: side\.other"):
            unit.output("side.other")
        with pytest.raises(KeyError, match=r"unit output is unavailable: missing\.none"):
            unit.output("missing.none")
        u2 = unit.output("s2.u2")
        assert unit.output("s2.u2") == u2
        return {"terminal_status": "SUCCEEDED", "final": u2["summary"]}

    units = (
        Unit("s1.u1", run_u1),
        Unit("s2.u2", run_u2),
        Unit("side.other", run_side),
        Unit("s4.u4", run_u4, dependencies=("s1.u1", "s2.u2")),
    )
    job = Job("job_fixture", "fixture", UnitExecutor(units).execute, units=units)
    claim = runner.begin_attempt(job, now=datetime(2026, 10, 8, tzinfo=timezone.utc))
    attempt_root = runner._context(job, claim).attempt_root

    for uid in ("s1.u1", "s2.u2", "side.other"):
        runner.execute_or_reuse_unit(job, claim, uid)

    u2_result = (unit_step_dir(attempt_root, "s2.u2") / "result.json").resolve()
    u2_size = len(u2_result.read_bytes())

    decoded_bytes = {
        "U1_UNUSED_DIRECT_DEP": 0,
        "U2_USED_DIRECT_DEP": 0,
    }
    decode_calls = {key: 0 for key in decoded_bytes}
    real_loads = json.loads

    def counting_loads(payload, *args, **kwargs):
        raw = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
        text = payload if isinstance(payload, str) else raw.decode("utf-8", errors="ignore")
        for marker in decoded_bytes:
            if marker in text:
                decoded_bytes[marker] += len(raw)
                decode_calls[marker] += 1
        return real_loads(payload, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(json, "loads", counting_loads)
        u4_out = runner.execute_or_reuse_unit(job, claim, "s4.u4")

    assert u4_out == {"terminal_status": "SUCCEEDED", "final": 65537}
    assert decoded_bytes["U1_UNUSED_DIRECT_DEP"] == 0
    assert decode_calls["U2_USED_DIRECT_DEP"] == 1
    assert decoded_bytes["U2_USED_DIRECT_DEP"] == u2_size

    finalized = runner.finalize_attempt(job, claim)
    assert finalized["status"]["status"] == "SUCCEEDED"
    assert finalized["result"]["outputs"]["s4.u4"] == {"terminal_status": "SUCCEEDED", "final": 65537}
    assert finalized["result"]["outputs"]["s1.u1"]["marker"] == "U1_UNUSED_DIRECT_DEP"


@pytest.mark.parametrize(
    ("damage", "expected_error"),
    (
        ("corrupt_result_same_size", r"completed unit result hash mismatch: s1\.u1"),
        ("missing_result", r"predecessor unit s1\.u1 did not complete before s2\.u2"),
        ("corrupt_receipt_status", r"predecessor unit s1\.u1 failed \(FAILED\)"),
        ("missing_receipt", r"predecessor unit s1\.u1 did not complete before s2\.u2"),
    ),
)
def test_persisted_unit_fails_closed_when_predecessor_is_tampered(
    tmp_path: Path, damage: str, expected_error: str,
) -> None:
    runner = JobRunner(load_config(write_config(tmp_path)))
    u2_completed = False

    def run_u2(unit):
        nonlocal u2_completed
        val = len(unit.output("s1.u1")["payload"])
        u2_completed = True
        return {"terminal_status": "SUCCEEDED", "n": val}

    units = (
        Unit("s1.u1", lambda _u: {"terminal_status": "SUCCEEDED", "payload": "A" * 4096}),
        Unit("s2.u2", run_u2, ("s1.u1",)),
    )
    job = Job("job_fixture", "fixture", UnitExecutor(units).execute, units=units)
    claim = runner.begin_attempt(job, now=datetime(2026, 10, 8, tzinfo=timezone.utc))
    attempt_root = runner._context(job, claim).attempt_root
    runner.execute_or_reuse_unit(job, claim, "s1.u1")

    u1_dir = unit_step_dir(attempt_root, "s1.u1")
    u1_result = u1_dir / "result.json"
    u1_status = u1_dir / "status.json"
    if damage == "corrupt_result_same_size":
        original = bytearray(u1_result.read_bytes())
        idx = original.index(b"AAAA")
        original[idx] = ord("B")
        u1_result.write_bytes(bytes(original))
    elif damage == "missing_result":
        u1_result.unlink()
    elif damage == "corrupt_receipt_status":
        doc = json.loads(u1_status.read_text(encoding="utf-8"))
        doc["status"] = "FAILED"
        u1_status.write_text(json.dumps(doc), encoding="utf-8")
    elif damage == "missing_receipt":
        u1_status.unlink()

    with pytest.raises(ValueError, match=expected_error):
        runner.execute_or_reuse_unit(job, claim, "s2.u2")
    assert not u2_completed

    claim_two = runner.begin_attempt(job, run_id=claim["run_id"], now=datetime(2026, 10, 8, tzinfo=timezone.utc))
    for uid in ("s1.u1", "s2.u2"):
        runner.execute_or_reuse_unit(job, claim_two, uid)
    assert u2_completed
    assert runner.finalize_attempt(job, claim_two)["status"]["status"] == "SUCCEEDED"


DEGRADED = "degraded_after_retry_fault"


def _predecessor_chain(tmp_path: Path, first_result: dict):
    """``s1.u1`` has run; ``s3.u3`` depends on it only through ``s2.u2``."""
    units = (
        Unit("s1.u1", lambda _unit: dict(first_result)),
        Unit("s2.u2", lambda _unit: {"terminal_status": "SUCCEEDED", "ran": True}, ("s1.u1",)),
        Unit("s3.u3", lambda _unit: {"terminal_status": "SUCCEEDED", "ran": True}, ("s2.u2",)),
    )
    job = Job("job_fixture", "fixture", UnitExecutor(units).execute, units=units)
    runner = JobRunner(load_config(write_config(tmp_path)))
    claim = runner.begin_attempt(job, now=datetime(2026, 10, 8, tzinfo=timezone.utc))
    runner.execute_or_reuse_unit(job, claim, "s1.u1")
    return runner, job, claim, unit_step_dir(runner._context(job, claim).attempt_root, "s1.u1")


def _receipt(unit_dir: Path) -> dict:
    return json.loads((unit_dir / "status.json").read_text(encoding="utf-8"))


def _drop_flag(unit_dir: Path) -> None:
    receipt = _receipt(unit_dir)
    del receipt[DEGRADED]
    (unit_dir / "status.json").write_text(json.dumps(receipt), encoding="utf-8")


def _fault() -> oom_guard.FaultRecord:
    return oom_guard.FaultRecord(
        fault_type="oom_sigkill",
        exit_code=-9,
        signal_name="SIGKILL",
        error_summary="worker killed",
        cgroup_oom_kill_delta=1,
        cgroup_memory_current=1,
        cgroup_memory_max=1,
    )


def test_step_start_does_not_parse_a_predecessor_result_whose_receipt_has_the_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner, job, claim, first = _predecessor_chain(tmp_path, {"terminal_status": "SUCCEEDED"})
    recorded = _receipt(first)["result_sha256"]
    (first / "result.json").write_bytes(b"not json")

    context = runner._context(job, claim)
    decoded: list[str] = []
    real_loads = json.loads

    def recording_loads(payload, *args, **kwargs):
        decoded.append(payload if isinstance(payload, str) else bytes(payload).decode("utf-8"))
        return real_loads(payload, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(json, "loads", recording_loads)
        entries, degraded = runner._collect_unit_predecessors(job, context, "s2.u2")

    assert decoded == [(first / "status.json").read_text(encoding="utf-8")]
    assert degraded == []
    assert entries == {"s1.u1": (first / "result.json", recorded)}
    # The step does not use the damaged result, so it runs; publication still refuses the attempt.
    assert runner.execute_or_reuse_unit(job, claim, "s2.u2")["ran"] is True
    runner.execute_or_reuse_unit(job, claim, "s3.u3")
    with pytest.raises(ValueError, match=r"s1\.u1"):
        runner.finalize_attempt(job, claim)


@pytest.mark.parametrize("older_receipt", (False, True), ids=("flag_in_receipt", "older_receipt"))
def test_a_degraded_predecessor_is_never_missed(tmp_path: Path, older_receipt: bool) -> None:
    runner, job, claim, first = _predecessor_chain(
        tmp_path, {"terminal_status": "COMPLETED_WITH_GAPS", DEGRADED: True}
    )
    assert _receipt(first)[DEGRADED] is True
    if older_receipt:
        _drop_flag(first)

    second = runner.execute_or_reuse_unit(job, claim, "s2.u2")
    third = runner.execute_or_reuse_unit(job, claim, "s3.u3")

    assert "ran" not in second and second["degraded_upstream_units"] == ["s1.u1"]
    assert "ran" not in third and third["degraded_upstream_units"] == ["s1.u1", "s2.u2"]
    second_dir = unit_step_dir(runner._context(job, claim).attempt_root, "s2.u2")
    assert _receipt(second_dir)[DEGRADED] is True


def test_an_older_receipt_with_a_healthy_result_runs_the_next_unit_without_parsing_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner, job, claim, first = _predecessor_chain(tmp_path, {"terminal_status": "SUCCEEDED"})
    _drop_flag(first)
    with monkeypatch.context() as patch:
        patch.setattr(units, "result_is_degraded", lambda _result: pytest.fail("the result was parsed"))
        assert runner._collect_unit_predecessors(job, runner._context(job, claim), "s2.u2")[1] == []
    assert runner.execute_or_reuse_unit(job, claim, "s2.u2")["ran"] is True


def test_the_flag_is_found_wherever_a_read_splits_the_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "result.json"
    atomic_json(path, {"a": "?" * 9, DEGRADED: True, "outputs": {"z": 1}})
    recorded = file_sha256(path)
    for size in range(1, path.stat().st_size + 1):
        monkeypatch.setattr(units, "_SCAN_CHUNK_BYTES", size)
        assert units.stored_result_is_degraded(path, recorded) is True, size


@pytest.mark.parametrize("result", ({DEGRADED: False}, {"outputs": {"u": {DEGRADED: True}}}, {"note": DEGRADED}),
                         ids=("false", "nested", "value"))
def test_the_key_name_alone_does_not_make_a_stored_result_degraded(tmp_path: Path, result: dict) -> None:
    path = tmp_path / "result.json"
    atomic_json(path, result)
    assert units.stored_result_is_degraded(path, file_sha256(path)) is False


@pytest.mark.parametrize("recorded", ("0" * 64, None), ids=("other_bytes", "no_hash"))
def test_a_stored_result_its_receipt_does_not_vouch_for_is_parsed(tmp_path: Path, recorded: str | None) -> None:
    path = tmp_path / "result.json"
    path.write_text('{"degraded_after_retry\\u005ffault": true}', encoding="utf-8")
    assert units.stored_result_is_degraded(path, recorded) is True
    path.write_text('{"terminal_status": "SUCC', encoding="utf-8")
    with pytest.raises(ValueError):
        units.stored_result_is_degraded(path, recorded)


def test_an_older_receipt_with_an_unreadable_result_is_refused(tmp_path: Path) -> None:
    runner, job, claim, first = _predecessor_chain(tmp_path, {"terminal_status": "SUCCEEDED"})
    _drop_flag(first)
    (first / "result.json").write_bytes(b"not json")
    with pytest.raises(ValueError, match=r"predecessor unit s1\.u1 has an unreadable result"):
        runner.execute_or_reuse_unit(job, claim, "s2.u2")


def test_unit_receipts_state_the_flag_while_running_and_after_failure(tmp_path: Path) -> None:
    seen: list[object] = []

    def handler(unit):
        seen.append(_receipt(unit.unit_root)[DEGRADED])
        raise RuntimeError("fixture failure")

    unit = Unit("work.only", handler)
    job = Job("job_fixture", "fixture", UnitExecutor((unit,)).execute, units=(unit,))
    runner = JobRunner(load_config(write_config(tmp_path)))
    claim = runner.begin_attempt(job, now=datetime(2026, 10, 8, tzinfo=timezone.utc))
    with pytest.raises(RuntimeError, match="fixture failure"):
        runner.execute_unit(job, claim, "work.only", oom_guard=False)

    receipt = _receipt(unit_step_dir(runner._context(job, claim).attempt_root, "work.only"))
    assert seen == [False]
    assert (receipt["status"], receipt[DEGRADED]) == ("FAILED", False)


@pytest.mark.parametrize("degraded", (False, True))
def test_unit_executor_receipts_state_the_flag(tmp_path: Path, degraded: bool) -> None:
    result = {"terminal_status": "COMPLETED_WITH_GAPS" if degraded else "SUCCEEDED"}
    if degraded:
        result[DEGRADED] = True
    unit = Unit("work.only", lambda _unit: dict(result))
    job = Job("job_fixture", "fixture", UnitExecutor((unit,)).execute, units=(unit,))
    runner = JobRunner(load_config(write_config(tmp_path)))
    context = runner._context(
        job, runner.begin_attempt(job, now=datetime(2026, 10, 8, tzinfo=timezone.utc))
    )
    UnitExecutor((unit,)).execute(context)
    assert _receipt(unit_step_dir(context.attempt_root, "work.only"))[DEGRADED] is degraded


@pytest.mark.parametrize("salvages", (False, True), ids=("degraded", "salvaged"))
def test_receipts_written_after_two_worker_faults_state_the_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, salvages: bool,
) -> None:
    class Handler:
        def __call__(self, _unit):
            return {"terminal_status": "SUCCEEDED"}

    handler = Handler()
    if salvages:
        handler.salvage_degraded = lambda _unit, **_kwargs: {"terminal_status": "COMPLETED_WITH_GAPS"}
    unit = Unit("work.only", handler)
    job = Job("job_fixture", "fixture", UnitExecutor((unit,)).execute, units=(unit,))
    runner = JobRunner(load_config(write_config(tmp_path)))
    claim = runner.begin_attempt(job, now=datetime(2026, 10, 8, tzinfo=timezone.utc))
    monkeypatch.setattr(
        oom_guard,
        "execute_with_oom_guard",
        lambda *_args, **_kwargs: oom_guard.GuardedExecutionOutcome(
            degraded=True, value=None, attempt_count=2, first_fault=_fault(), second_fault=_fault()
        ),
    )
    result = runner.execute_unit(job, claim, "work.only", oom_guard=True)
    receipt = _receipt(unit_step_dir(runner._context(job, claim).attempt_root, "work.only"))
    assert receipt["status"] == "SUCCEEDED"
    assert receipt[DEGRADED] is (result.get(DEGRADED) is True) is (not salvages)


def test_a_stop_while_writing_a_degraded_result_leaves_no_earlier_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner, job, claim, first = _predecessor_chain(tmp_path, {"terminal_status": "SUCCEEDED"})
    context = runner._context(job, claim)

    class Stopped(BaseException):
        pass

    def stop(_path):
        raise Stopped

    monkeypatch.setattr("appsec_review.runtime.runner.file_sha256", stop)
    with pytest.raises(Stopped):
        runner._write_degraded_unit_receipt(
            job,
            context,
            job.units[0],
            gap_record=oom_guard.build_retry_fault_gap(
                job_id=job.job_id, unit_id="s1.u1", first_fault=_fault(), second_fault=_fault()
            ),
            started_at="2026-10-08T00:00:00+00:00",
        )
    with pytest.raises(ValueError, match=r"s1\.u1 did not complete before s2\.u2"):
        runner._collect_unit_predecessors(job, context, "s2.u2")
