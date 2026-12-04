from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

import pytest

from appsec_review.config import load_config
from appsec_review.runtime import Job, JobRunner, Unit, UnitExecutor
from appsec_review.runtime.runner import _accepted_retrieval_manifest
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

    job = Job("job_fixture", "fixture", handler, (pre,), (post,), units=(Unit("work.only", handler),))
    outcome = JobRunner(load_config(write_config(tmp_path))).run(
        job,
        now=datetime(2026, 10, 8, tzinfo=timezone.utc),
    )

    assert calls == ["pre", "handler", "post"]
    assert outcome["status"]["status"] == "SUCCEEDED"
    assert outcome["status"]["run_id"] == "2026-10-08-0001"
    configuration = tmp_path / "runs" / "2026-10-08-0001" / "data" / "configuration"
    assert (configuration / "appsec-review.toml").read_bytes() == (tmp_path / "appsec-review.toml").read_bytes()
    manifest = json.loads((configuration / "manifest.json").read_text(encoding="utf-8"))
    resolved = configuration / "resolved.json"
    assert manifest["schema"] == "appsec-review/run-configuration/2"
    assert manifest["source_sha256"]
    assert resolved.read_bytes() == load_config(tmp_path / "appsec-review.toml").resolved_json
    assert manifest["resolved"] == {"path": "resolved.json",
                                     "sha256": hashlib.sha256(resolved.read_bytes()).hexdigest()}


def test_specialized_manifest_does_not_replace_global_retrieval_manifest(tmp_path: Path) -> None:
    standard = tmp_path / "data" / "indices" / "standard.json"
    specialized = tmp_path / "data" / "indexes" / "owasp" / "specialized.json"
    for path, schema in ((standard, "appsec-review/index-manifest/1"),
                         (specialized, "appsec-review/owasp-index-manifest/1")):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"schema": schema}), encoding="utf-8")
    artifacts = [{
        "path": path.relative_to(tmp_path).as_posix(),
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    } for path in (standard, specialized)]

    selected = _accepted_retrieval_manifest(tmp_path, artifacts)

    assert selected is not None
    assert selected[1] == standard.resolve()
    assert _accepted_retrieval_manifest(tmp_path, artifacts[1:]) is None


def test_failed_job_has_a_terminal_receipt(tmp_path: Path) -> None:
    def fail(context):
        raise RuntimeError("expected failure")

    job = Job("job_fixture", "fixture", fail, units=(Unit("work.only", fail),))
    runner = JobRunner(load_config(write_config(tmp_path)))
    with pytest.raises(RuntimeError, match="expected failure"):
        runner.run(job, now=datetime(2026, 10, 8, tzinfo=timezone.utc))

    status_path = next((tmp_path / "runs").glob("*/data/jobs/job_fixture/attempts/*/status.json"))
    status = json.loads(status_path.read_text(encoding="utf-8"))
    assert status["status"] == "FAILED"
    assert status["error"]["type"] == "RuntimeError"


def test_failed_attempt_replay_completes_interrupted_finalization_without_rewriting_diagnostics(
        tmp_path, monkeypatch):
    from appsec_review.observability import PipelineLog

    runner = JobRunner(load_config(write_config(tmp_path)))
    job = Job("job_fixture", "fixture", lambda _: {}, units=(Unit("work.only", lambda _: {}),))
    claim = runner.begin_attempt(job)
    context = runner._context_from_claim(job, claim)
    calls = 0
    original = runner._publish_rejection

    def interrupt(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise OSError("interrupted failure finalization")
        return original(*args, **kwargs)

    monkeypatch.setattr(runner, "_publish_rejection", interrupt)
    with pytest.raises(OSError, match="interrupted"):
        runner.fail_attempt(job, claim, LookupError("original"))
    paths = [context.attempt_root / "status.json", context.attempt_root / "logs/traceback.txt",
             *context.attempt_root.glob("rejected-*.json")]
    before = {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in paths}
    runner.fail_attempt(job, claim, ValueError("replay must preserve original"))
    runner.fail_attempt(job, claim, ValueError("idempotent"))
    assert before == {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in paths}
    assert (context.attempt_root / "failure-finalized.json").is_file()
    assert (context.attempt_root / "rejected-handoff.json").is_file()
    records, partial = PipelineLog(context.run_root).read()
    assert not partial
    assert sum(record["event_type"] == "JOB_FAILED" for record in records) == 1
    assert sum(record["event_type"] == "HANDOFF_REJECTED" for record in records) == 1
    assert not (context.attempt_root.parent.parent / "latest.json").exists()


def test_attempt_publication_and_failure_never_rebuild_run_wide_metrics(tmp_path, monkeypatch):
    # The run summary re-verifies every handoff in the run; rebuilding it on each publication made
    # serialized Dagster finalize ops grow with run progress. Only run-level drivers write it.
    from appsec_review.observability import telemetry

    def refuse(run_root):
        raise AssertionError("attempt publication rebuilt run-wide metrics")

    monkeypatch.setattr(telemetry, "aggregate_run_metrics", refuse)
    runner = JobRunner(load_config(write_config(tmp_path)))
    accepted = runner.run(Job("job_fixture", "fixture", lambda _: {},
                              units=(Unit("work.only", lambda _: {}),)))
    run_id = accepted["status"]["run_id"]

    def fail(_):
        raise RuntimeError("expected failure")

    with pytest.raises(RuntimeError, match="expected failure"):
        runner.run(Job("job_fixture", "fixture", lambda _: {}, units=(Unit("work.only", fail),)),
                   run_id=run_id)
    assert accepted["handoff"]["status"] == "ACCEPTED"
    assert not (tmp_path / "runs" / run_id / "data/telemetry/summary.json").exists()


def test_failed_step_replay_repairs_interrupted_event_without_rewriting_status(tmp_path, monkeypatch):
    from appsec_review.observability import PipelineLog

    runner = JobRunner(load_config(write_config(tmp_path)))
    job = Job("job_fixture", "fixture", lambda _: {}, units=(Unit("work.only", lambda _: {}),))
    claim = runner.begin_attempt(job)
    context = runner._context_from_claim(job, claim)
    marker = context.attempt_root / "steps/work/lifecycle.json"
    with monkeypatch.context() as patch:
        def interrupted(*args, **kwargs):
            raise OSError("event unavailable")
        patch.setattr(context.events, "write", interrupted)
        with pytest.raises(OSError, match="event unavailable"):
            runner._fail_step(context, "work", LookupError("original"))
    before = marker.read_bytes(), marker.stat().st_mtime_ns
    runner._fail_step(context, "work", ValueError("replay"))
    runner._fail_step(context, "work", ValueError("again"))
    assert before == (marker.read_bytes(), marker.stat().st_mtime_ns)
    records, _ = PipelineLog(context.run_root).read()
    assert sum(record["event_type"] == "STEP_FAILED" for record in records) == 1


def test_split_failures_close_step_attempt_once_and_preserve_accepted_pointer(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from appsec_review.observability import PipelineLog

    def fail(unit):
        raise LookupError(unit.unit_id)

    runner = JobRunner(load_config(write_config(tmp_path)))
    good = Job("job_fixture", "fixture", lambda _: {},
               units=(Unit("work.first", lambda _: {"terminal_status": "SUCCEEDED"}),))
    accepted = runner.run(good)
    root = Path(accepted["attempt_root"]).parents[4]
    latest = root / "data/jobs/job_fixture/latest.json"
    original = latest.read_bytes()
    job = Job("job_fixture", "fixture", fail,
              units=(Unit("work.first", fail), Unit("work.second", fail)))
    claim = runner.begin_attempt(job, run_id=accepted["status"]["run_id"])
    def execute(unit):
        with pytest.raises(LookupError, match=unit.unit_id):
            runner.execute_or_reuse_unit(job, claim, unit.unit_id)
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(execute, job.units))
    attempt = root / claim["attempt_path"]
    assert json.loads((attempt / "status.json").read_bytes())["status"] == "FAILED"
    assert json.loads((attempt / "steps/work/lifecycle.json").read_bytes())["status"] == "FAILED"
    assert all(json.loads((attempt / f"steps/work/tasks/{name}/status.json").read_bytes())["status"]
               == "FAILED" for name in ("first", "second"))
    rejection = (attempt / "rejected-handoff.json").read_bytes()
    runner.fail_attempt(job, claim, RuntimeError("replay"))
    assert (attempt / "rejected-handoff.json").read_bytes() == rejection
    assert latest.read_bytes() == original
    with pytest.raises(ValueError, match="failed attempt cannot publish"):
        runner.finalize_attempt(job, claim)
    events, _ = PipelineLog(root).read()
    failed = [event for event in events if event["attempt_id"] == claim["attempt_id"]]
    assert sum(event["event_type"] == "JOB_FAILED" for event in failed) == 1
    assert sum(event["event_type"] == "STEP_FAILED" for event in failed) == 1
    assert sum(event["event_type"] == "HANDOFF_REJECTED" for event in failed) == 1


def test_failed_input_preparation_records_terminal_without_executing_unit(tmp_path):
    def forbidden(unit):
        pytest.fail("invalid upstream reached unit execution")

    job = Job("job_fixture", "fixture", forbidden, units=(Unit("work.only", forbidden),))
    runner = JobRunner(load_config(write_config(tmp_path)))
    with pytest.raises(ValueError, match="expected exactly one accepted handoff"):
        runner.begin_attempt(job, upstream_handoffs={"job_missing": "0" * 64})
    attempt = next((tmp_path / "runs").glob("*/data/jobs/job_fixture/attempts/attempt_0001"))
    claim = json.loads((attempt / "claim.json").read_text())
    assert claim["upstream_handoffs"] == {"job_missing": "0" * 64}
    assert "input_manifest_path" not in claim
    assert json.loads((attempt / "status.json").read_text())["status"] == "FAILED"
    assert not (attempt / "steps").exists()
    events = [json.loads(line) for line in (attempt / "logs/events.jsonl").read_text().splitlines()]
    preparation = [event for event in events if event.get("operation_id") == "attempt.prepare_inputs"]
    assert [event["event"] for event in preparation] == ["OPERATION_STARTED", "OPERATION_COMPLETED"]
    assert preparation[-1]["terminal_status"] == "FAILED"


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
        runner.run(Job("job_fixture", "fixture", UnitExecutor(units).execute, units=units),
                   now=datetime(2026, 10, 8, tzinfo=timezone.utc))

    attempt = next((tmp_path / "runs").glob("*/data/jobs/job_fixture/attempts/attempt_0001"))

    def receipt(unit_id: str) -> dict | None:
        step, task = unit_id.split(".")
        path = attempt / "steps" / step / "tasks" / task / "status.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None

    assert calls == ["first.fetch", "second.fetch", "second.publish"]
    assert receipt("first.fetch")["status"] == "FAILED"
    assert receipt("first.publish") is None
    assert receipt("second.publish")["status"] == "SUCCEEDED"
    assert json.loads((attempt / "status.json").read_text(encoding="utf-8"))["status"] == "FAILED"


@pytest.mark.parametrize("declared", (False, True), ids=("undeclared", "declared"))
@pytest.mark.parametrize("mode", ("strict", "first_party_managed"))
def test_platform_declaration_controls_accepted_attempt_reuse(
        tmp_path: Path, declared: bool, mode: str) -> None:
    # A label without a generated source manifest no longer admits reuse.
    if declared:
        from tests.release_support import write_release
        write_release(tmp_path, ("job_fixture",))
    from appsec_review.runtime.launch import complete
    from appsec_review.runtime.resume import ResumePlanner

    path = write_config(tmp_path)
    target = tmp_path / "target"
    target.mkdir()
    with path.open("a", encoding="utf-8") as stream:
        stream.write(
            f'\n[review_policy]\nmode = "{mode}"\nproject_id = "fixture"\n'
            'approved_first_party_projects = ["fixture"]\ncustody = "application_private_v1"\n'
            f'target_root = {json.dumps(str(target))}\n'
            '\n[review_policy.releases]\nvalidation = "fixture-validation/1"\n')
        if declared:
            stream.write('platform = "fixture-platform/1"\n')
    config = load_config(path)
    calls = []

    def produce(unit):
        calls.append(unit.job.attempt_id)
        artifact = unit.job.attempt_root / "fixture.json"
        artifact.write_text('{"value": 7}\n', encoding="utf-8")
        return {"artifact": {"path": artifact.relative_to(unit.job.run_root).as_posix(),
                             "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest()}}

    job = Job("job_fixture", "fixture", produce, units=(Unit("work.only", produce),))
    first = JobRunner(config).run(job, now=datetime(2026, 10, 8, tzinfo=timezone.utc),
                                 target_root=target, source_fingerprint="target")
    run_id = first["status"]["run_id"]
    run_root = config.runtime.runs_dir / run_id
    published = {item["path"]: item for item in first["handoff"]["artifacts"]}
    for name in ("status.json", "result.json"):
        receipt = Path(first["attempt_root"]) / "steps/work/tasks/only" / name
        reference = published[receipt.relative_to(run_root).as_posix()]
        assert reference["sha256"] == hashlib.sha256(receipt.read_bytes()).hexdigest()
        assert reference["size_bytes"] == receipt.stat().st_size
    if mode == "first_party_managed":
        from appsec_review.storage.admission import consume_admission
        from appsec_review.storage.validation import validation_scope
        with validation_scope(run_root):
            assert consume_admission(run_root, first["handoff"])
    original_claim_path = Path(first["attempt_root"]) / "claim.json"
    original_claim_bytes = original_claim_path.read_bytes()
    configuration_path = config.runtime.runs_dir / run_id / "data/configuration/resolved.json"
    configuration_bytes = configuration_path.read_bytes()
    reasons, accepted_hash = ResumePlanner(
        config, config.runtime.runs_dir / run_id, (job,), "target", target_root=target).accepted(job, {})
    assert reasons == (() if declared else ("missing_release_identity",))
    assert accepted_hash == first["handoff_sha256"]

    runner = JobRunner(config)
    claim = runner.begin_or_reuse_attempt(job, run_id=run_id,
                                        target_root=target, source_fingerprint="target")
    assert bool(claim.get("reused")) is declared
    assert claim["review_policy"] == config.review_policy.view()
    second = complete(runner, job, claim)
    assert second["status"]["status"] == "SUCCEEDED"
    assert len(calls) == (1 if declared else 2)
    assert (second["handoff"]["attempt_id"] == first["handoff"]["attempt_id"]) is declared
    assert original_claim_path.read_bytes() == original_claim_bytes
    assert configuration_path.read_bytes() == configuration_bytes


RUNTIME_IDENTITY_JOBS = ("job_ci_configuration_analysis", "job_evidence_collection",
                         "job_review_prioritization", "job_source_history_analysis")


@pytest.mark.parametrize("name", ("status.json", "result.json"))
@pytest.mark.parametrize("damage", ("missing", "symlink"))
def test_handoff_rejects_unsafe_terminal_receipts(tmp_path: Path, name: str, damage: str) -> None:
    def produce(unit):
        return {"value": 7}

    def damage_receipt(context, result):
        path = context.attempt_root / "steps/work/tasks/only" / name
        path.unlink()
        if damage == "symlink":
            path.symlink_to(context.attempt_root / "claim.json")

    job = Job("job_fixture", "fixture", produce, output_validators=(damage_receipt,),
              units=(Unit("work.only", produce),))
    with pytest.raises(ValueError, match="unit terminal receipt is missing or unsafe"):
        JobRunner(load_config(write_config(tmp_path))).run(
            job, now=datetime(2026, 10, 8, tzinfo=timezone.utc))
    assert not list((tmp_path / "runs").rglob("handoff.json"))


@pytest.mark.parametrize("job_id", RUNTIME_IDENTITY_JOBS)
def test_runtime_identity_uses_declarations_without_reading_checkout_or_working_directory(
        job_id: str, tmp_path: Path, monkeypatch) -> None:
    from appsec_review.config.assurance import ComponentReleases
    from appsec_review.runtime.registry import builtin_registry

    repository = tmp_path / "release-root"
    from tests.release_support import write_release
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
    assert job.identities(repository, ComponentReleases({
        **releases.view(), job_id: "fixture-job/2"}))["implementation"] != expected["implementation"]


def test_builtin_job_construction_does_not_discover_or_read_platform_source(tmp_path, monkeypatch):
    from appsec_review.config.assurance import ComponentReleases
    from appsec_review.runtime.registry import builtin_registry

    root = Path(__file__).resolve().parents[1]
    supplied = tuple(root / name for name in ("src", "containers", "rules", ".venv"))
    registry = builtin_registry()
    from tests.release_support import write_release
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



@pytest.mark.parametrize("mode", ("strict", "first_party_managed"))
def test_begin_attempt_shares_validation_scope_across_input_preparation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str,
) -> None:
    from appsec_review.runtime.consume import accepted_upstream
    from appsec_review.runtime.contracts import (
        Availability, EvidenceAuthority, InputRequirement, JobContract, MissingPolicy,
    )
    from appsec_review.runtime.launch import complete
    from appsec_review.storage import validation as validation_mod

    path = write_config(tmp_path)
    target = tmp_path / "target"
    target.mkdir()
    with path.open("a", encoding="utf-8") as stream:
        stream.write(
            "\n[jobs.job_consumer]\nname = \"consumer\"\nworkers = 1\n"
            "\n[jobs.job_consumer_two]\nname = \"consumer_two\"\nworkers = 1\n"
            f'\n[review_policy]\nmode = "{mode}"\nproject_id = "fixture"\n'
            'approved_first_party_projects = ["fixture"]\ncustody = "application_private_v1"\n'
            f'target_root = {json.dumps(str(target))}\n'
            '\n[review_policy.releases]\nvalidation = "fixture-validation/1"\n'
        )
    config = load_config(path)
    runner = JobRunner(config)

    def produce(unit):
        shard = unit.job.attempt_root / "upstream-shard.bin"
        shard.write_bytes(b"node-record\n" * 512)
        return {
            "artifact": {
                "path": shard.relative_to(unit.job.run_root).as_posix(),
                "sha256": hashlib.sha256(shard.read_bytes()).hexdigest(),
                "size_bytes": shard.stat().st_size,
            }
        }

    producer = Job("job_fixture", "fixture", produce, units=(Unit("work.only", produce),))
    produced = runner.run(
        producer,
        now=datetime(2026, 10, 8, tzinfo=timezone.utc),
        target_root=target,
        source_fingerprint="target",
    )
    run_id = produced["status"]["run_id"]
    run_root = tmp_path / "runs" / run_id
    latest_producer = json.loads((run_root / "data/jobs/job_fixture/latest.json").read_text(encoding="utf-8"))
    producer_sha = latest_producer["handoff_sha256"]
    shard_rel = produced["handoff"]["outputs"]["work.only"]["artifact"]["path"]
    shard_abs = (run_root / shard_rel).resolve()

    def bind_consumer_identity(_target_root, consumer_run_root):
        accepted = accepted_upstream(consumer_run_root, "job_fixture", required=True)
        assert accepted is not None
        return accepted.sha256

    def consume_unit(_unit):
        return {"ok": True}

    consumer_contract = JobContract(
        inputs=(
            InputRequirement(
                "job_fixture",
                "handoff",
                "appsec-review/job-handoff/2",
                authority=EvidenceAuthority.PRODUCER_EVIDENCE,
                availability=Availability.REQUIRED,
                missing=MissingPolicy.REJECT,
            ),
        ),
    )
    consumer = Job(
        "job_consumer",
        "consumer",
        consume_unit,
        units=(Unit("work.only", consume_unit),),
        consumes=("job_fixture",),
        run_input_identity=bind_consumer_identity,
        contract=consumer_contract,
    )
    consumer_two = Job(
        "job_consumer_two",
        "consumer_two",
        consume_unit,
        units=(Unit("work.only", consume_unit),),
        consumes=("job_fixture",),
        run_input_identity=bind_consumer_identity,
        contract=consumer_contract,
    )

    real_sha256 = validation_mod.file_sha256
    shard_hashes = 0

    def counting_sha256(candidate: Path) -> str:
        nonlocal shard_hashes
        if Path(candidate).resolve() == shard_abs:
            shard_hashes += 1
        return real_sha256(candidate)

    monkeypatch.setattr(validation_mod, "file_sha256", counting_sha256)

    # 1. Direct begin_attempt: resolve_job_inputs + consumable_handoffs + bind_input_identity + admit_upstreams
    claim_one = runner.begin_attempt(
        consumer,
        run_id=run_id,
        now=datetime(2026, 10, 8, tzinfo=timezone.utc),
        target_root=target,
        source_fingerprint="target",
        upstream_handoffs={"job_fixture": producer_sha},
    )
    assert shard_hashes == 1
    assert validation_mod.current_validation(run_root) is None
    outcome_one = complete(runner, consumer, claim_one)
    assert outcome_one["status"]["status"] == "SUCCEEDED"

    # 2. Dagster launch path begin_or_reuse_attempt -> begin_attempt also hashes once (not 4-5x)
    shard_hashes = 0
    claim_two = runner.begin_or_reuse_attempt(
        consumer_two,
        run_id=run_id,
        now=datetime(2026, 10, 8, tzinfo=timezone.utc),
        target_root=target,
        source_fingerprint="target",
        upstream_handoffs={"job_fixture": producer_sha},
    )
    assert shard_hashes == 1
    assert validation_mod.current_validation(run_root) is None
    outcome_two = complete(runner, consumer_two, claim_two)
    assert outcome_two["status"]["status"] == "SUCCEEDED"


def test_persisted_unit_verifies_all_predecessors_without_decoding_unused_ancestors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import appsec_review.runtime.runner as runner_mod

    runner = JobRunner(load_config(write_config(tmp_path)))

    def run_u1(_unit):
        return {
            "terminal_status": "SUCCEEDED",
            "marker": "U1_ANCESTOR_PAYLOAD",
            "blob": "x" * 65536,
        }

    def run_u2(unit):
        u1 = unit.output("s1.u1")
        return {
            "terminal_status": "SUCCEEDED",
            "marker": "U2_INTERMEDIATE_PAYLOAD",
            "u1_len": len(u1["blob"]),
            "pad": "y" * 16384,
        }

    def run_u3(unit):
        u2 = unit.output("s2.u2")
        return {
            "terminal_status": "SUCCEEDED",
            "marker": "U3_DIRECT_PAYLOAD",
            "summary": u2["u1_len"] + 1,
        }

    def run_side(_unit):
        return {"terminal_status": "SUCCEEDED", "side": 99}

    def run_u4(unit):
        assert list(unit.outputs) == ["s1.u1", "s2.u2", "s3.u3"]
        assert len(unit.outputs) == 3
        assert "s1.u1" in unit.outputs
        assert "s2.u2" in unit.outputs
        assert "s3.u3" in unit.outputs
        assert "side.other" not in unit.outputs
        assert unit.outputs.get("side.other") is None
        with pytest.raises(KeyError, match=r"unit output is unavailable: side\.other"):
            unit.output("side.other")
        with pytest.raises(KeyError, match=r"unit output is unavailable: missing\.none"):
            unit.output("missing.none")
        u3 = unit.output("s3.u3")
        assert unit.output("s3.u3") == u3
        return {"terminal_status": "SUCCEEDED", "final": u3["summary"]}

    units = (
        Unit("s1.u1", run_u1),
        Unit("s2.u2", run_u2, dependencies=("s1.u1",)),
        Unit("s3.u3", run_u3, dependencies=("s2.u2",)),
        Unit("side.other", run_side),
        Unit("s4.u4", run_u4, dependencies=("s3.u3",)),
    )
    job = Job("job_fixture", "fixture", UnitExecutor(units).execute, units=units)
    claim = runner.begin_attempt(job, now=datetime(2026, 10, 8, tzinfo=timezone.utc))
    attempt_root = runner._context_from_claim(job, claim).attempt_root

    for uid in ("s1.u1", "s2.u2", "s3.u3", "side.other"):
        runner.execute_or_reuse_unit(job, claim, uid)

    u1_result = (attempt_root / "steps/s1/tasks/u1/result.json").resolve()
    u2_result = (attempt_root / "steps/s2/tasks/u2/result.json").resolve()
    u3_result = (attempt_root / "steps/s3/tasks/u3/result.json").resolve()
    u3_size = len(u3_result.read_bytes())

    hashed_paths: list[Path] = []
    real_file_sha256 = runner_mod.file_sha256

    def counting_sha256(candidate: Path) -> str:
        resolved = Path(candidate).resolve()
        hashed_paths.append(resolved)
        return real_file_sha256(candidate)

    decoded_bytes = {
        "U1_ANCESTOR_PAYLOAD": 0,
        "U2_INTERMEDIATE_PAYLOAD": 0,
        "U3_DIRECT_PAYLOAD": 0,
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
        patch.setattr(runner_mod, "file_sha256", counting_sha256)
        patch.setattr(json, "loads", counting_loads)
        u4_out = runner.execute_or_reuse_unit(job, claim, "s4.u4")

    assert u4_out == {"terminal_status": "SUCCEEDED", "final": 65537}
    assert u1_result in hashed_paths
    assert u2_result in hashed_paths
    assert u3_result in hashed_paths
    assert decoded_bytes["U1_ANCESTOR_PAYLOAD"] == 0
    assert decoded_bytes["U2_INTERMEDIATE_PAYLOAD"] == 0
    assert decode_calls["U3_DIRECT_PAYLOAD"] == 1
    assert decoded_bytes["U3_DIRECT_PAYLOAD"] == u3_size

    finalized = runner.finalize_attempt(job, claim)
    assert finalized["status"]["status"] == "SUCCEEDED"
    assert finalized["handoff"]["status"] == "ACCEPTED"
    assert finalized["result"]["outputs"]["s4.u4"] == {"terminal_status": "SUCCEEDED", "final": 65537}
    assert finalized["result"]["outputs"]["s1.u1"]["marker"] == "U1_ANCESTOR_PAYLOAD"


@pytest.mark.parametrize(
    ("damage", "expected_error"),
    (
        ("corrupt_result_same_size", r"completed unit result changed: s1\.u1"),
        ("missing_result", r"completed unit result changed: s1\.u1"),
        ("corrupt_receipt_status", r"dependency receipt is unavailable: s1\.u1"),
        ("missing_receipt", r"dependency receipt is unavailable: s1\.u1"),
    ),
)
def test_persisted_unit_fails_closed_when_unused_ancestor_is_tampered(
    tmp_path: Path, damage: str, expected_error: str,
) -> None:
    runner = JobRunner(load_config(write_config(tmp_path)))
    u4_invoked = False

    def run_u4(unit):
        nonlocal u4_invoked
        u4_invoked = True
        return {"terminal_status": "SUCCEEDED", "v": unit.output("s3.u3")["v"]}

    units = (
        Unit("s1.u1", lambda _u: {"terminal_status": "SUCCEEDED", "payload": "A" * 4096}),
        Unit("s2.u2", lambda u: {"terminal_status": "SUCCEEDED", "n": len(u.output("s1.u1")["payload"])}, ("s1.u1",)),
        Unit("s3.u3", lambda u: {"terminal_status": "SUCCEEDED", "v": u.output("s2.u2")["n"]}, ("s2.u2",)),
        Unit("s4.u4", run_u4, ("s3.u3",)),
    )
    job = Job("job_fixture", "fixture", UnitExecutor(units).execute, units=units)
    claim = runner.begin_attempt(job, now=datetime(2026, 10, 8, tzinfo=timezone.utc))
    attempt_root = runner._context_from_claim(job, claim).attempt_root
    for uid in ("s1.u1", "s2.u2", "s3.u3"):
        runner.execute_or_reuse_unit(job, claim, uid)

    u1_dir = attempt_root / "steps/s1/tasks/u1"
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
        runner.execute_or_reuse_unit(job, claim, "s4.u4")
    assert not u4_invoked

    # Cross-attempt isolation: a fresh attempt in the same run executes cleanly.
    claim_two = runner.begin_attempt(job, run_id=claim["run_id"], now=datetime(2026, 10, 8, tzinfo=timezone.utc))
    for uid in ("s1.u1", "s2.u2", "s3.u3", "s4.u4"):
        runner.execute_or_reuse_unit(job, claim_two, uid)
    assert u4_invoked
    assert runner.finalize_attempt(job, claim_two)["status"]["status"] == "SUCCEEDED"
