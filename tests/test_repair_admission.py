from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import threading
from types import SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.config.assurance import ComponentReleases
from appsec_review.runtime import GraphRunner, Job, JobRunner, Unit
from appsec_review.runtime.failure_replay import failure_manifest
from appsec_review.runtime.repair import (
    compatible_dataset_change,
    admit_repair, current_binding, plan_repair, stopped_reasons, worker_scope,
)
from appsec_review.runtime.release import MANIFEST_NAME, load_release
from appsec_review.runtime.resume import ResumePlanner
from appsec_review.storage import FileLock, LockUnavailable, atomic_json, canonical_json
from tests.release_support import write_release
from tests.test_job_runtime import write_config


def fixture(root, ids=("job_fixture",)):
    config_path = write_config(root)
    with config_path.open("a") as stream:
        for job_id in ids:
            if job_id != "job_fixture":
                stream.write(f'\n[jobs.{job_id}]\nname = "{job_id}"\nworkers = 1\n')
                if job_id == "job_target_catalog":
                    stream.write(
                        "[jobs.job_target_catalog.settings]\n"
                        "max_document_files = 100\n"
                        "max_document_file_bytes = 65536\n"
                        "max_document_records = 1000\n"
                    )
    write_release(root, ids)
    config = load_config(config_path)
    calls = []
    def build(job_id):
        def produce(context):
            calls.append((job_id, context.unit_id, context.job.attempt_id))
            return {"value": 7}
        return Job(job_id, "fixture" if job_id == "job_fixture" else job_id, produce,
                   units=(Unit("work.only", produce),))
    return config, tuple(build(job_id) for job_id in ids), calls


def test_undeclared_labels_do_not_substitute_for_source_identity(tmp_path):
    config, (job,), _ = fixture(tmp_path)
    labels = ComponentReleases({"platform": "same", "validation": "same"})
    before = job.identities(tmp_path, labels)
    (tmp_path / "release-src/job_fixture/job.py").write_text("VERSION = 2\n")
    # Review-time lookup only reads the release, never scans changed installed/source payloads.
    assert job.identities(tmp_path, labels) == before
    write_release(tmp_path, (job.job_id,))
    assert job.identities(tmp_path, labels) != before
    (tmp_path / MANIFEST_NAME).unlink()
    assert job.identities(tmp_path, labels)["implementation"] == "undeclared"


@pytest.mark.parametrize("path", [
    "release-src/job_fixture/job.py", "release-src/shared.py",
    "release-src/validator.json", "release-src/mounted.sh",
])
def test_each_declared_dependency_changes_build_identity(tmp_path, path):
    config, (job,), _ = fixture(tmp_path)
    before = load_release(tmp_path)
    target = tmp_path / path
    target.write_text(target.read_text() + ("\n# changed\n" if target.suffix == ".py" else "\n "))
    after = write_release(tmp_path, (job.job_id,))
    assert before["jobs"][job.job_id] != after["jobs"][job.job_id]
    assert canonical_json(after) == canonical_json(write_release(tmp_path, (job.job_id,)))
    assert (before["scripts_sha256"] != after["scripts_sha256"]) is (target.suffix == ".sh")


def test_release_lookup_never_opens_payloads(tmp_path, monkeypatch):
    config, (job,), _ = fixture(tmp_path)
    original = Path.open
    def bounded(path, *args, **kwargs):
        assert path.name == MANIFEST_NAME
        return original(path, *args, **kwargs)
    monkeypatch.setattr(Path, "open", bounded)
    assert job.identities(tmp_path)["implementation"] != "undeclared"


def test_branch_selective_force_and_repaired_job_preserve_independent_branch(tmp_path):
    config, jobs, calls = fixture(tmp_path, ("job_a", "job_b", "job_c", "job_d"))
    dependencies = {"job_a": (), "job_b": ("job_a",), "job_c": (), "job_d": ("job_b", "job_c")}
    graph = GraphRunner(config, jobs, dependencies=dependencies)
    first = graph.run(target_root=tmp_path, source_fingerprint="none")
    root = config.runtime.runs_dir / first["run_id"]
    forced = graph.plan(first["run_id"], "none", force_from="job_b")
    assert [item.action for item in forced] == ["REUSE", "RUN", "REUSE", "REVALIDATE"]
    old = (root / "data/configuration/resolved.json").read_bytes()
    old_claim = (root / "data/jobs/job_b/attempts/attempt_0001/claim.json").read_bytes()
    (tmp_path / "release-src/job_b/job.py").write_text("VERSION = 2\n")
    write_release(tmp_path, (job.job_id for job in jobs))
    plan = plan_repair(config, root, jobs, "none", dependencies=dependencies)
    assert plan["admissible"] is True
    assert [item["action"] for item in plan["decisions"]] == ["REUSE", "RUN", "REUSE", "REVALIDATE"]
    assert canonical_json(plan) == canonical_json(plan_repair(config, root, jobs, "none", dependencies=dependencies))
    with pytest.raises(ValueError, match="plan-repair"):
        graph.run(target_root=tmp_path, source_fingerprint="none", run_id=first["run_id"])
    binding = admit_repair(config, root, jobs, plan, dependencies=dependencies)
    assert binding["repair"]
    second = graph.run(target_root=tmp_path, source_fingerprint="none", run_id=first["run_id"])
    assert [item["action"] for item in second["decisions"]] == ["REUSE", "RUN", "REUSE", "REVALIDATE"]
    # job_b re-ran with the same evidence, so job_d's pins are equivalent and its attempt is reused.
    assert second["jobs"]["job_d"]["revalidation"] == "REUSE"
    assert old == (root / "data/configuration/resolved.json").read_bytes()
    assert old_claim == (root / "data/jobs/job_b/attempts/attempt_0001/claim.json").read_bytes()
    assert calls.count(("job_c", "work.only", "attempt_0001")) == 1
    assert len(calls) == 5


@pytest.fixture(scope="module")
def planning_upstream_seed(tmp_path_factory):
    import re
    from unittest.mock import patch
    from appsec_review.jobs.job_build_environment_analysis import build_job as environment_job
    from appsec_review.jobs.job_review_intake import build_job as intake_job
    from appsec_review.jobs.job_review_intake.job import source_fingerprint
    from appsec_review.jobs.job_target_catalog import build_job as catalog_job
    import contextlib
    import os

    @contextlib.contextmanager
    def _blocking_seed_lock(lock_path: Path):
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with lock_path.open("a+b") as handle:
            if os.name != "nt":
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            else:
                yield

    ids = ("job_review_intake", "job_target_catalog", "job_build_environment_analysis",
           "job_target_analysis_plan", "job_cpp_compiled_analysis")
    worker_base = tmp_path_factory.getbasetemp()
    session_base = worker_base.parent if worker_base.name.startswith("popen-gw") else worker_base
    seed_dir = session_base / "planning-upstream-seed"
    ready_marker = seed_dir / ".seed-meta.json"
    with _blocking_seed_lock(session_base / "planning-upstream-seed.lock"):
        if not ready_marker.exists():
            seed_dir.mkdir(mode=0o700, exist_ok=True)
            seed_dir.chmod(0o700)
            target = seed_dir / "target"
            target.mkdir(exist_ok=True)
            (target / "setup.sh").write_bytes(b"SDK_ROOT=tools/sdk\n")
            keep = set(ids)
            header_re = re.compile(r"^\s*\[\[?([^\]]+?)\]?\]\s*(?:#.*)?$")
            kept_lines: list[str] = []
            skip = False
            for line in (Path(__file__).resolve().parents[1] / "appsec-review.toml").read_text(
                encoding="utf-8"
            ).splitlines(keepends=True):
                match = header_re.match(line)
                if match:
                    section = match.group(1).strip()
                    skip = section.startswith("jobs.") and section.split(".", 2)[1] not in keep
                if not skip:
                    kept_lines.append(line)
            base_text = "".join(kept_lines)
            policy = '[review_policy]\nmode = "strict"\napproved_first_party_projects = []'
            toml_text = base_text.replace(
                policy,
                '[review_policy]\nmode = "first_party_managed"\nproject_id = "synthetic-environment"\n'
                'approved_first_party_projects = ["synthetic-environment"]\n'
                f'target_root = {json.dumps(str(target))}\ncustody = "application_private_v1"',
            )
            with patch("os.fsync", lambda _fd: None):
                write_release(seed_dir, ids)
                config_path = seed_dir / "appsec-review.toml"
                config_path.write_bytes(toml_text.encode("utf-8"))
                seed_config = load_config(config_path)
                source = source_fingerprint(target)
                result = GraphRunner(
                    seed_config, [intake_job(), catalog_job(), environment_job()]
                ).run(target_root=target, source_fingerprint=source)
                ready_marker.write_text(
                    json.dumps({"run_id": result["run_id"], "source": source}),
                    encoding="utf-8",
                )
        meta = json.loads(ready_marker.read_text(encoding="utf-8"))
    seed_config = load_config(seed_dir / "appsec-review.toml")
    return seed_dir, seed_config, seed_dir / "target", meta["source"], meta["run_id"], ids


def _published_planning_context(tmp_path, planning_upstream_seed, orchestration):
    import shutil
    from dataclasses import replace
    from appsec_review.jobs.job_build_environment_analysis import build_job as environment_job
    from appsec_review.jobs.job_review_intake import build_job as intake_job
    from appsec_review.jobs.job_target_analysis_plan import build_job as planning_job
    from appsec_review.jobs.job_target_catalog import build_job as catalog_job

    seed_dir, seed_config, target, source, run_id, ids = planning_upstream_seed
    shutil.copytree(seed_dir / "runs", tmp_path / "runs")
    shutil.copytree(seed_dir / "release-src", tmp_path / "release-src")
    shutil.copy2(seed_dir / "implementation-release.json", tmp_path / "implementation-release.json")
    shutil.copy2(seed_dir / "appsec-review.toml", tmp_path / "appsec-review.toml")
    config = replace(
        seed_config,
        source_path=tmp_path / "appsec-review.toml",
        runtime=replace(
            seed_config.runtime,
            repository_root=tmp_path,
            runs_dir=tmp_path / "runs",
            data_dir=tmp_path / "data",
            metadata_dir=tmp_path / "metadata",
        ),
    )
    root = config.runtime.runs_dir / run_id
    planner = planning_job(infer=lambda *_args, **_kwargs: pytest.fail("unexpected model call"))
    output = JobRunner(config).run(planner, run_id=root.name, target_root=target,
                                   source_fingerprint=source, orchestration=orchestration)
    jobs = (intake_job(), catalog_job(), environment_job(), planner)
    return config, root, target, source, jobs, output, ids


@pytest.fixture
def planning_unit_io(monkeypatch):
    # These units verify admission and immutable bytes, not physical disk-flush durability.
    monkeypatch.setattr("os.fsync", lambda _fd: None)


@pytest.mark.usefixtures("planning_unit_io")
@pytest.mark.parametrize("orchestration", [
    {"workflow": "target_analysis_plan"},
    {"workflow": "wave1_review"},
    {"workflow": "standalone"},
], ids=["single-job", "graph", "standalone"])
def test_repair_preserves_verified_planning_launch_context(tmp_path, planning_upstream_seed, orchestration):
    config, root, target, source, jobs, output, ids = _published_planning_context(
        tmp_path, planning_upstream_seed, orchestration)
    claim_path = Path(output["attempt_root"]) / "claim.json"
    original = claim_path.read_bytes()
    (tmp_path / "release-src/job_cpp_compiled_analysis/job.py").write_text("VERSION = 2\n")
    write_release(tmp_path, ids)

    plan = plan_repair(config, root, jobs, source, target_root=target)

    assert plan["admissible"], plan["refusals"]
    assert [row["action"] for row in plan["decisions"]] == ["REUSE"] * len(jobs)
    assert plan["decisions"][-1]["handoff_sha256"] == output["handoff_sha256"]
    binding = admit_repair(config, root, jobs, plan, target_root=target)
    assert binding["repair"] and claim_path.read_bytes() == original
    assert not (claim_path.parent.parent / "attempt_0002").exists()


@pytest.mark.usefixtures("planning_unit_io")
def test_scoped_source_repair_threads_retained_environment_pin_to_planning_boundary(
        tmp_path, planning_upstream_seed, monkeypatch):
    import sys
    bin_dir = str(Path(__file__).resolve().parents[1] / "deploy" / "dagster" / "bin")
    if bin_dir not in sys.path:
        sys.path.insert(0, bin_dir)
    from reexecute_run import scoped_source_repair

    config, root, target, source, jobs, output, ids = _published_planning_context(
        tmp_path, planning_upstream_seed, {"workflow": "wave1_review"})
    pins = dict(output["handoff"]["upstream_handoff_sha256"])
    binding = current_binding(root)
    (tmp_path / "release-src/job_target_analysis_plan/job.py").write_text("VERSION = 2\n")
    write_release(tmp_path, ids)

    by_id = {job.job_id: job for job in jobs}
    dependencies = {
        "job_review_intake": (),
        "job_target_catalog": (),
        "job_build_environment_analysis": ("job_target_catalog",),
        "job_target_analysis_plan": ("job_review_intake", "job_target_catalog", "job_build_environment_analysis"),
    }
    monkeypatch.setattr("appsec_review.runtime.registry.builtin_registry", lambda: SimpleNamespace(
        job_ids=lambda: tuple(by_id), build=by_id.__getitem__))
    monkeypatch.setattr("appsec_review.orchestration.topology.wave1_dependencies", lambda _ids: dependencies)
    monkeypatch.setattr("appsec_review.runtime.launch.configured_target", lambda *_args: target)
    monkeypatch.setattr("appsec_review.jobs.cataloging.source_fingerprint", lambda _target: source)

    with pytest.raises(ValueError, match="environment reference is not the accepted producer"):
        scoped_source_repair(config, root, ["target_analysis_plan__begin"], load_release(tmp_path), binding)

    plan, selected, selected_deps, resolved_target = scoped_source_repair(
        config, root, ["target_analysis_plan__begin"], load_release(tmp_path), binding,
        retained_handoffs=pins)
    assert plan["admissible"] is True, plan["refusals"]
    assert plan["initial_upstream"] == dict(sorted(pins.items()))
    assert [job.job_id for job in selected] == ["job_target_analysis_plan"]
    assert [row["action"] for row in plan["decisions"]] == ["RUN"]
    committed = admit_repair(config, root, selected, plan, target_root=resolved_target, dependencies=selected_deps)
    assert committed["repair"]["path"] == f"data/recovery/repairs/{plan['plan_sha256']}.json"


@pytest.mark.usefixtures("planning_unit_io")
@pytest.mark.parametrize("damage", ["claim", "environment"])
def test_repair_context_does_not_authorize_changed_claim_or_environment(tmp_path, planning_upstream_seed, damage):
    config, root, target, source, jobs, output, _ = _published_planning_context(
        tmp_path, planning_upstream_seed, {"workflow": "target_analysis_plan"})
    if damage == "claim":
        path = Path(output["attempt_root"]) / "claim.json"
        path.write_bytes(path.read_bytes() + b"\n")
        with pytest.raises(ValueError, match="identity|changed|mismatch"):
            plan_repair(config, root, jobs, source, target_root=target)
    else:
        changed = JobRunner(config).run(
            jobs[2], run_id=root.name, target_root=target, source_fingerprint=source)
        assert changed["handoff_sha256"] != output["handoff"]["upstream_handoff_sha256"][jobs[2].job_id]
        plan = plan_repair(config, root, jobs, source, target_root=target)
        assert plan["decisions"][-1]["action"] in {"RUN", "INVALIDATE"}
    assert current_binding(root)["repair"] is None


def test_failed_job_does_not_fall_back_to_older_accepted_attempt(tmp_path):
    config, (job,), _ = fixture(tmp_path)
    runner = JobRunner(config)
    first = runner.run(job)
    def fail(context):
        raise RuntimeError("reproduce")
    with pytest.raises(RuntimeError, match="partial failure"):
        runner.run(replace(job, units=(Unit("work.only", fail),)), run_id=first["status"]["run_id"])
    root = config.runtime.runs_dir / first["status"]["run_id"]
    reasons, _ = ResumePlanner(config, root, (job,), "none").accepted(job, {})
    assert reasons == ("a newer unaccepted attempt supersedes the accepted job",)


def test_successful_portable_unit_is_admitted_into_fresh_attempt(tmp_path):
    config, (job,), calls = fixture(tmp_path)
    def bad(context):
        raise RuntimeError("external boundary failed")
    broken = replace(job, units=(*job.units, Unit("work.bad", bad)))
    runner = JobRunner(config)
    with pytest.raises(RuntimeError, match="partial failure"):
        runner.run(broken)
    root = next(path for path in config.runtime.runs_dir.iterdir() if path.name != "metadata")
    old = root / "data/jobs/job_fixture/attempts/attempt_0001"
    old_claim = (old / "claim.json").read_bytes()
    fixed = replace(job, units=(*job.units, Unit("work.bad", lambda context: {"fixed": True})))
    plan = plan_repair(config, root, (fixed,), "none")
    assert plan["unit_decisions"]["job_fixture"]["work.only"] == {
        "action": "RUN", "reason": "whole-job attempt; no prior cell reuse",
    }
    assert plan["unit_decisions"]["job_fixture"]["work.bad"]["action"] == "RUN"
    admit_repair(config, root, (fixed,), plan)
    result = runner.run(fixed, run_id=root.name)
    assert result["status"]["attempt_id"] == "attempt_0002"
    assert len(calls) == 2
    assert (old / "claim.json").read_bytes() == old_claim
    assert json.loads((old / "status.json").read_bytes())["status"] == "FAILED"


@pytest.mark.parametrize("case", ["never-started", "changed-implementation"])
def test_repair_does_not_probe_inputs_when_no_checkpoint_can_be_reused(tmp_path, case):
    config, jobs, _calls = fixture(tmp_path, ("job_source", "job_candidate"))
    runner = JobRunner(config)
    outcome = runner.run(jobs[0])
    root = runner.runs.resolve(outcome["status"]["run_id"])
    candidate = jobs[1]
    if case == "changed-implementation":
        def fail(_unit):
            raise RuntimeError("fixture failure")
        with pytest.raises(RuntimeError, match="partial failure"):
            runner.run(replace(candidate, units=(Unit("work.only", fail),)), run_id=root.name)
        (tmp_path / "release-src/job_candidate/job.py").write_text("VERSION = 2\n")
        write_release(tmp_path, tuple(job.job_id for job in jobs))
    candidate = replace(candidate, run_input_identity=lambda *_args: pytest.fail("unnecessary input probe"))
    plan = plan_repair(config, root, (candidate,), "none")
    assert plan["admissible"], plan["refusals"]
    assert plan["unit_decisions"]["job_candidate"]["work.only"]["action"] == "RUN"


def _artifact_checkpoint(tmp_path, *, interrupted=False):
    from appsec_review.runtime.datasets import artifact_only
    from appsec_review.storage.shared import immutable_bytes, verify_reference

    config, (job,), calls = fixture(tmp_path)

    def produce(unit):
        calls.append(unit.job.attempt_id)
        ref = immutable_bytes(
            unit.job.run_root, (unit.unit_root / "evidence.bin").relative_to(unit.job.run_root).as_posix(),
            b"retained evidence")
        return {"artifact": ref}

    def fail(unit):
        raise RuntimeError("external boundary failed")

    def consume(unit):
        assert verify_reference(unit.job.run_root, unit.output("work.only")["artifact"]).read_bytes() == b"retained evidence"
        return {"verified": True}

    declaration = artifact_only(
        "checkpoint_evidence", "work", "inventory", "appsec-review/checkpoint-fixture/1",
        "Retained fixture evidence.",
        artifacts=("data/jobs/job_fixture/attempts/*/steps/work/tasks/only/evidence.bin",),
        reason="offline checkpoint fixture")
    broken = replace(job, datasets=(declaration,), units=(
        Unit("work.only", produce), Unit("work.bad", fail, ("work.only",))))
    runner = JobRunner(config)
    if interrupted:
        claim = runner.begin_attempt(
            broken, orchestration={"system": "dagster", "run_id": "interrupted-dispatch"})
        runner.execute_or_reuse_unit(broken, claim, "work.only")
        root = runner.runs.resolve(claim["run_id"])
    else:
        with pytest.raises(RuntimeError, match="partial failure"):
            runner.run(broken)
        root = next(path for path in config.runtime.runs_dir.iterdir() if path.name != "metadata")
    fixed = replace(broken, units=(broken.units[0], Unit("work.bad", consume, ("work.only",))))
    return config, runner, fixed, root, calls


@pytest.mark.parametrize("interrupted", [False, True], ids=["failed", "dagster-interrupted"])
def test_hash_bound_artifact_checkpoint_reuses_stopped_work_without_rewriting_history(tmp_path, interrupted):
    from appsec_review.runtime.repair import verify_dispatch_stop

    config, runner, job, root, calls = _artifact_checkpoint(tmp_path, interrupted=interrupted)
    old = root / "data/jobs/job_fixture/attempts/attempt_0001"
    original = {name: (old / name).read_bytes() for name in ("claim.json", "status.json")}
    if interrupted:
        refused = plan_repair(config, root, (job,), "none")
        assert not refused["admissible"]
        assert refused["unit_decisions"][job.job_id]["work.only"]["action"] == "RUN"
        instance = SimpleNamespace(
            get_run_by_id=lambda _: SimpleNamespace(
                is_finished=True, tags={"appsec/application_run_id": root.name}),
            run_launcher=SimpleNamespace(
                supports_check_run_worker_health=True,
                check_run_worker_health=lambda _: SimpleNamespace(status=SimpleNamespace(value="NOT_FOUND"))),
        )
        verify_dispatch_stop(config, root, "interrupted-dispatch", instance=instance)
    plan = plan_repair(config, root, (job,), "none")
    assert plan["admissible"], plan["refusals"]
    assert plan["unit_decisions"][job.job_id]["work.only"] == {
        "action": "RUN", "reason": "whole-job attempt; no prior cell reuse",
    }
    assert plan["unit_decisions"][job.job_id]["work.bad"]["action"] == "RUN"
    admit_repair(config, root, (job,), plan)
    outcome = runner.run(job, run_id=root.name)
    assert calls == ["attempt_0001", "attempt_0002"]
    assert outcome["status"]["attempt_id"] == "attempt_0002"
    assert {name: (old / name).read_bytes() for name in original} == original
    status = json.loads((Path(outcome["attempt_root"]) / "steps/work/tasks/only/status.json").read_bytes())
    assert "reused_checkpoint" not in status


@pytest.mark.parametrize("damage", ["missing", "tampered", "symlink"])
def test_artifact_checkpoint_refuses_unverified_bytes(tmp_path, damage):
    config, _runner, job, root, _calls = _artifact_checkpoint(tmp_path)
    artifact = root / "data/jobs/job_fixture/attempts/attempt_0001/steps/work/tasks/only/evidence.bin"
    if damage == "tampered":
        artifact.write_bytes(b"changed evidence")
    else:
        artifact.unlink()
        if damage == "symlink":
            target = tmp_path / "external.bin"
            target.write_bytes(b"retained evidence")
            artifact.symlink_to(target)
    plan = plan_repair(config, root, (job,), "none")
    decisions = plan["unit_decisions"][job.job_id]
    assert decisions["work.only"] == {
        "action": "RUN", "reason": "whole-job attempt; no prior cell reuse",
    }
    assert decisions["work.bad"]["action"] == "RUN"


@pytest.mark.parametrize("damage", ["missing", "corrupt"])
def test_checkpoint_corruption_fails_closed(tmp_path, damage):
    config, (job,), _ = fixture(tmp_path)
    def fail(context):
        raise RuntimeError("failed")
    broken = replace(job, units=(*job.units, Unit("work.bad", fail)))
    with pytest.raises(RuntimeError):
        JobRunner(config).run(broken)
    root = next(path for path in config.runtime.runs_dir.iterdir() if path.name != "metadata")
    path = root / "data/jobs/job_fixture/attempts/attempt_0001/steps/work/tasks/only/result.json"
    path.unlink() if damage == "missing" else path.write_text("{}")
    plan = plan_repair(config, root, (broken,), "none")
    assert plan["unit_decisions"]["job_fixture"]["work.only"]["action"] == "RUN"


@pytest.mark.parametrize("stage", ["outcomes", "handoff", "validated_event", "status", "latest",
                                  "accepted_event", "published"])
def test_failed_publication_stage_never_reuses_partial_handoff(tmp_path, monkeypatch, stage):
    import appsec_review.runtime.runner as module
    config, (job,), _ = fixture(tmp_path)
    original = module.atomic_json
    original_immutable = module.immutable_bytes
    original_event = module.JobRunner._handoff_event
    fired = False
    def write(path, value):
        nonlocal fired
        match = (stage == "status" and path.name == "status.json" and value.get("status") == "SUCCEEDED"
                 and "job_id" in value or stage == "latest" and path.name == "latest.json"
                 or stage == "published" and path.name == "published.json")
        if match and not fired:
            fired = True
            raise OSError("publication interruption")
        return original(path, value)
    def immutable(root, path, data):
        nonlocal fired
        if not fired and ((stage == "outcomes" and path.endswith("/outcomes.json"))
                          or (stage == "handoff" and path.endswith("/handoff.json"))):
            fired = True
            raise OSError("publication interruption")
        return original_immutable(root, path, data)
    def event(context, name, *args):
        nonlocal fired
        if not fired and ((stage == "validated_event" and name == "HANDOFF_VALIDATED")
                          or (stage == "accepted_event" and name == "HANDOFF_ACCEPTED")):
            fired = True
            raise OSError("publication interruption")
        return original_event(context, name, *args)
    monkeypatch.setattr(module, "atomic_json", write)
    monkeypatch.setattr(module, "immutable_bytes", immutable)
    monkeypatch.setattr(module.JobRunner, "_handoff_event", staticmethod(event))
    with pytest.raises(OSError, match="publication interruption"):
        JobRunner(config).run(job)
    root = next(path for path in config.runtime.runs_dir.iterdir() if path.name != "metadata")
    assert ResumePlanner(config, root, (job,), "none").plan(emit_event=False)[0].action == "RUN"
    attempt = root / "data/jobs/job_fixture/attempts/attempt_0001"
    assert json.loads((attempt / "status.json").read_bytes())["status"] == "FAILED"
    assert not (attempt / "published.json").exists()


def test_missing_commit_marker_refuses_even_an_otherwise_valid_handoff(tmp_path):
    config, (job,), _ = fixture(tmp_path)
    result = JobRunner(config).run(job)
    (Path(result["attempt_root"]) / "published.json").unlink()
    root = config.runtime.runs_dir / result["status"]["run_id"]
    reasons, _ = ResumePlanner(config, root, (job,), "none").accepted(job, {})
    assert reasons and "corrupt" in reasons[0]


def test_config_schema_and_unknown_release_refuse_repair(tmp_path):
    config, (job,), _ = fixture(tmp_path)
    outcome = JobRunner(config).run(job)
    root = config.runtime.runs_dir / outcome["status"]["run_id"]
    changed = replace(config, resolved_sha256="f" * 64)
    plan = plan_repair(changed, root, (job,), "none")
    assert not plan["admissible"]
    assert any("frozen configuration" in reason for reason in plan["refusals"])
    assert not plan_repair(config, root, (replace(job, schema_identity="new"),), "none")["admissible"]
    (tmp_path / MANIFEST_NAME).unlink()
    assert not plan_repair(config, root, (job,), "none")["admissible"]


def test_historical_run_requires_explicit_rerun_and_supports_successor(tmp_path):
    config, (job,), _ = fixture(tmp_path)
    (tmp_path / MANIFEST_NAME).unlink()
    result = JobRunner(config).run(job)
    root = config.runtime.runs_dir / result["status"]["run_id"]
    write_release(tmp_path, (job.job_id,))
    assert not plan_repair(config, root, (job,), "none")["admissible"]
    plan = plan_repair(config, root, (job,), "none", historical_rerun=True, successor=True)
    assert plan["admissible"]
    result = admit_repair(config, root, (job,), plan)
    assert result["successor_run_id"] != root.name
    assert result["imported_successes"] == []
    assert root.exists()
    successor = config.runtime.runs_dir / result["successor_run_id"]
    assert (successor / "data/configuration/resolved.json").read_bytes() == (
        root / "data/configuration/resolved.json").read_bytes()


def test_active_workers_and_cleanup_uncertainty_refuse(tmp_path):
    config, (job,), _ = fixture(tmp_path)
    result = JobRunner(config).run(job)
    root = config.runtime.runs_dir / result["status"]["run_id"]
    with worker_scope(config, root):
        assert "a registered worker is still active" in stopped_reasons(config, root)
        assert not plan_repair(config, root, (job,), "none")["admissible"]
    ledger = config.runtime.metadata_dir / "resource-admission/leases.json"
    atomic_json(ledger, {"schema": "appsec-review/resource-leases/1",
                         "leases": {"x": {"quarantine": "cleanup uncertain"}}})
    assert any("leases" in value for value in stopped_reasons(config, root))


@pytest.mark.parametrize("status", ["FAILED", "SUCCEEDED", "COMPLETED_WITH_GAPS", "RUNNING"])
def test_legacy_terminal_status_is_not_proof_that_workers_stopped(tmp_path, status):
    config, (job,), _ = fixture(tmp_path)
    outcome = JobRunner(config).run(job)
    root = config.runtime.runs_dir / outcome["status"]["run_id"]
    legacy = root / "data/jobs/job_fixture/attempts/attempt_0002"
    atomic_json(legacy / "claim.json", {
        "run_id": root.name, "job_id": job.job_id, "attempt_id": "attempt_0002",
        "orchestration": {"system": "local"}})
    atomic_json(legacy / "status.json", {"status": status})
    assert "historical worker stop state is unknown" in stopped_reasons(config, root)
    with pytest.raises(ValueError, match="historical worker stop state is unknown"):
        JobRunner(config).begin_attempt(job, run_id=root.name)


def test_claim_of_the_live_dagster_dispatch_needs_no_stop_receipt(tmp_path):
    """A resumed Dagster dispatch writes its first job's claim before its second job begins; that
    claim is the live run's own, not a historical dispatch that needs verify-repair-stop. Regression
    for smoke-cpp run 2026-11-13-0001, whose resume refused at image_pin_verification__begin."""
    from appsec_review.runtime.repair import WORKER_PROTOCOL
    config, (job,), _ = fixture(tmp_path)
    outcome = JobRunner(config).run(job)
    root = config.runtime.runs_dir / outcome["status"]["run_id"]
    live = root / "data/jobs/job_fixture/attempts/attempt_0002"
    atomic_json(live / "claim.json", {
        "run_id": root.name, "job_id": job.job_id, "attempt_id": "attempt_0002",
        "worker_protocol": WORKER_PROTOCOL, "orchestration": {"system": "dagster", "run_id": "dispatch-live"}})
    atomic_json(live / "status.json", {"status": "SUCCEEDED"})
    message = "Dagster dispatch stop requires verify-repair-stop, not just a failed step"
    assert message in stopped_reasons(config, root)
    assert message not in stopped_reasons(config, root, current_dispatch="dispatch-live")
    JobRunner(config).begin_attempt(job, run_id=root.name,
                                    orchestration={"system": "dagster", "run_id": "dispatch-live"})
    with pytest.raises(ValueError, match="verify-repair-stop"):
        JobRunner(config).begin_attempt(job, run_id=root.name,
                                        orchestration={"system": "dagster", "run_id": "dispatch-other"})


def test_parallel_workers_of_the_live_dagster_dispatch_are_not_stopped_workers(tmp_path):
    """Jobs of one dispatch run in parallel; a rerun with prior attempts must not refuse a job's
    begin because a sibling job of the same dispatch is active. Regression for smoke-cpp run
    2026-11-13-0001, dispatch abd5d04f, which refused build_environment_analysis__begin and
    source_history_analysis__begin with "a registered worker is still active"."""
    config, (job,), _ = fixture(tmp_path)
    outcome = JobRunner(config).run(job)
    root = config.runtime.runs_dir / outcome["status"]["run_id"]
    live = {"system": "dagster", "run_id": "dispatch-live"}
    with worker_scope(config, root, preparing_job="job_sibling", orchestration=live):
        assert "a registered worker is still active" in stopped_reasons(config, root)
        assert "a registered worker is still active" not in stopped_reasons(config, root, current_dispatch="dispatch-live")
        JobRunner(config).begin_attempt(job, run_id=root.name, orchestration=live)
        with pytest.raises(ValueError, match="registered worker is still active"):
            JobRunner(config).begin_attempt(job, run_id=root.name,
                                            orchestration={"system": "dagster", "run_id": "dispatch-other"})


def test_leases_of_the_live_dagster_dispatch_are_not_retained_leases(tmp_path):
    """Sibling jobs of one dispatch hold resource leases while they run; a rerun job's begin must not
    read them as leases a stopped run left behind. Regression for smoke-cpp run 2026-11-14-0001,
    dispatch 94d89f59, which refused three begins with "retained host resource leases require
    existing cleanup verification"."""
    config, (job,), _ = fixture(tmp_path)
    outcome = JobRunner(config).run(job)
    root = config.runtime.runs_dir / outcome["status"]["run_id"]
    ledger = config.runtime.metadata_dir / "resource-admission/leases.json"
    lease = {"pid": 1, "process_identity": "x", "containers": [], "reservation": {"cpu": 1, "memory_mb": 1},
             "limits": {"cpu": 1, "memory_mb": 1, "io_slots": 1}, "action": "scan", "dispatch": "dispatch-live"}
    atomic_json(ledger, {"schema": "appsec-review/resource-leases/1", "leases": {"a": lease}})
    message = "retained host resource leases require existing cleanup verification"
    assert message in stopped_reasons(config, root)
    assert message not in stopped_reasons(config, root, current_dispatch="dispatch-live")
    assert message in stopped_reasons(config, root, current_dispatch="dispatch-other")
    atomic_json(ledger, {"schema": "appsec-review/resource-leases/1",
                         "leases": {"a": {**lease, "quarantine": "cleanup uncertain"}}})
    assert message in stopped_reasons(config, root, current_dispatch="dispatch-live")


def test_begin_never_loads_the_whole_pipeline_log(tmp_path, monkeypatch):
    """A begin reads one fact from the run-wide log (RUN_STARTED present?) by streaming; loading the log
    whole killed poc_generation__begin on smoke-cpp run 2026-11-14-0003 (2.06 GB log, 5 GiB cgroup)."""
    from appsec_review.observability.events import PipelineLog
    config, (job,), _ = fixture(tmp_path)
    monkeypatch.setattr(PipelineLog, "read", lambda self: pytest.fail("begin loaded the whole pipeline log"))
    outcome = JobRunner(config).run(job)
    root = config.runtime.runs_dir / outcome["status"]["run_id"]
    assert PipelineLog(root).contains(lambda record: record["event_type"] == "RUN_STARTED")
    assert outcome["status"]["status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}


def test_compatible_dataset_change_compares_the_recorded_json_with_the_live_contract(tmp_path):
    """The recorded contract is JSON (lists); the live one holds tuples. Adding one declaration must read
    as a compatible widening. Regression for smoke-cpp run 2026-11-14-0005, whose in-place repair was
    refused with "unsupported dataset compatibility change for job_codeql_analysis" after one dataset
    was added to the CodeQL job."""
    from appsec_review.runtime.datasets import artifact_only, dataset_contract
    before = (artifact_only("plan", "plan", "codeql", "appsec-review/x/1", "Plan.", artifacts=("data/a/*.json",),
                            reason="r"),)
    after = before + (artifact_only("cache", "execution", "codeql", "appsec-review/y/1", "Cache.",
                                    artifacts=("data/b/*.json", "data/b/*.lock"), reason="r"),)
    recorded = json.loads(canonical_json(dataset_contract("job_fixture", ["plan", "execution"], before)))
    live = dataset_contract("job_fixture", ["plan", "execution"], after)
    assert recorded["sha256"] != live["sha256"]
    assert compatible_dataset_change(recorded, live) is True
    assert compatible_dataset_change(json.loads(canonical_json(live)), recorded) is False


def test_failure_manifest_is_reference_only_and_redacts_environment(tmp_path, monkeypatch):
    config, (job,), _ = fixture(tmp_path)
    monkeypatch.setenv("MODEL_TOKEN", "do-not-disclose")
    def fail(context):
        raise RuntimeError("do-not-disclose")
    with pytest.raises(RuntimeError):
        JobRunner(config).run(replace(job, units=(Unit("work.only", fail),)))
    root = next(path for path in config.runtime.runs_dir.iterdir() if path.name != "metadata")
    value = failure_manifest(config, root, job.job_id, "attempt_0001")
    assert "do-not-disclose" not in json.dumps(value)
    assert value["automatic_execution"] is False
    assert any(item["path"].endswith("traceback.txt") for item in value["references"])
    assert value["environment_requirements"][-1] == {"name": "MODEL_TOKEN", "value": "[REDACTED]"}


def test_concurrent_or_stale_repair_claims_are_rejected(tmp_path):
    config, (job,), _ = fixture(tmp_path)
    result = JobRunner(config).run(job)
    root = config.runtime.runs_dir / result["status"]["run_id"]
    plan = plan_repair(config, root, (job,), "none", force_from=job.job_id)
    with FileLock(root / "data/recovery/admission.lock"):
        with pytest.raises(LockUnavailable):
            admit_repair(config, root, (job,), plan)
    admit_repair(config, root, (job,), plan)
    with pytest.raises(ValueError, match="changed"):
        admit_repair(config, root, (job,), plan)


def test_two_concurrent_repair_claimants_have_one_winner(tmp_path):
    config, (job,), _ = fixture(tmp_path)
    outcome = JobRunner(config).run(job)
    root = config.runtime.runs_dir / outcome["status"]["run_id"]
    plan = plan_repair(config, root, (job,), "none", force_from=job.job_id)
    barrier = threading.Barrier(2)
    results = []
    def claim():
        barrier.wait()
        try:
            admit_repair(config, root, (job,), plan)
            results.append("admitted")
        except (ValueError, LockUnavailable):
            results.append("refused")
    workers = [threading.Thread(target=claim) for _ in range(2)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(10)
        assert not worker.is_alive()
    assert sorted(results) == ["admitted", "refused"]


@pytest.mark.parametrize("status", ["RUNNING", "UNKNOWN", "FAILED"])
def test_launcher_stop_must_be_verified_not_asserted(tmp_path, status):
    from appsec_review.runtime.repair import verify_dispatch_stop
    config, (job,), _ = fixture(tmp_path)
    outcome = JobRunner(config).run(job)
    root = config.runtime.runs_dir / outcome["status"]["run_id"]
    instance = SimpleNamespace(
        get_run_by_id=lambda run_id: SimpleNamespace(tags={"appsec/application_run_id": root.name},
                                                     is_finished=True),
        run_launcher=SimpleNamespace(supports_check_run_worker_health=True,
            check_run_worker_health=lambda run: SimpleNamespace(status=SimpleNamespace(value=status))))
    with pytest.raises(ValueError, match="unconfirmed"):
        verify_dispatch_stop(config, root, "fixture-dispatch", instance=instance)
    instance.run_launcher.supports_check_run_worker_health = False
    with pytest.raises(ValueError, match="cannot verify"):
        verify_dispatch_stop(config, root, "fixture-dispatch", instance=instance)
    assert not (root / "data/recovery/dispatches/fixture-dispatch.json").exists()


def test_default_run_launcher_workers_are_verified_through_the_code_server(tmp_path, monkeypatch):
    """HAL5000, first gate run: DefaultRunLauncher has no check_run_worker_health, so every relaunch after a
    failed attempt was refused. Its workers are subprocesses of the code server, whose GetCurrentRuns lists
    exactly the ones still alive; a terminal run the server no longer lists has a stopped worker."""
    from appsec_review.runtime import repair
    config, (job,), _ = fixture(tmp_path)
    outcome = JobRunner(config).run(job)
    root = config.runtime.runs_dir / outcome["status"]["run_id"]

    class DefaultRunLauncher:  # the class name is the launcher's identity; it has no health API
        supports_check_run_worker_health = False

    current_runs = ["other-dispatch"]
    monkeypatch.setattr(repair, "code_server_worker_status",
                        lambda run: "RUNNING" if run.run_id in current_runs else "NOT_FOUND")
    run = SimpleNamespace(run_id="fixture-dispatch", is_finished=True,
                          tags={"appsec/application_run_id": root.name, ".dagster/grpc_info": '{"host": "code-location", "port": 4000}'})
    instance = SimpleNamespace(get_run_by_id=lambda run_id: run, run_launcher=DefaultRunLauncher())
    receipt = repair.verify_dispatch_stop(config, root, "fixture-dispatch", instance=instance)
    assert receipt["worker_status"] == "NOT_FOUND" and receipt["terminal"] is True
    assert (root / "data/recovery/dispatches/fixture-dispatch.json").exists()
    current_runs.append("fixture-dispatch")
    with pytest.raises(ValueError, match="unconfirmed: RUNNING"):
        repair.verify_dispatch_stop(config, root, "fixture-dispatch", instance=instance)


def test_code_server_worker_status_asks_the_server_and_fails_closed():
    from appsec_review.runtime.repair import code_server_worker_status
    from dagster._grpc.types import GetCurrentRunsResult
    from dagster._serdes import serialize_value

    def client(current, error=None):
        return lambda: SimpleNamespace(get_current_runs=lambda: serialize_value(
            GetCurrentRunsResult(current_runs=current, serializable_error_info=error)))

    run = SimpleNamespace(run_id="d1", tags={".dagster/grpc_info": '{"host": "code-location", "port": 4000}'})
    assert code_server_worker_status(run, client_factory=client(["d2"])) == "NOT_FOUND"
    assert code_server_worker_status(run, client_factory=client(["d1", "d2"])) == "RUNNING"
    with pytest.raises(ValueError, match="did not answer"):
        code_server_worker_status(run, client_factory=lambda: SimpleNamespace(
            get_current_runs=lambda: (_ for _ in ()).throw(ConnectionError("refused"))))
    with pytest.raises(ValueError, match="no code-server address"):
        code_server_worker_status(SimpleNamespace(run_id="d1", tags={}), client_factory=client([]))


def test_code_server_worker_status_behind_the_proxy_uses_can_cancel_execution():
    """`dagster code-server start` fronts the server with a proxy that has no GetCurrentRuns (HAL5000:
    UNIMPLEMENTED) but forwards CanCancelExecution, answered from the fronted server's executions table."""
    from appsec_review.runtime.repair import code_server_worker_status
    from dagster._core.errors import DagsterUserCodeUnreachableError
    from dagster._grpc.types import CanCancelExecutionRequest, CanCancelExecutionResult
    from dagster._serdes import serialize_value

    def proxy(executing: set[str]):
        def unimplemented():
            raise DagsterUserCodeUnreachableError("Could not reach user code server. gRPC Error code: UNIMPLEMENTED")

        def can_cancel(request):
            assert isinstance(request, CanCancelExecutionRequest)
            return serialize_value(CanCancelExecutionResult(can_cancel=request.run_id in executing))

        return lambda: SimpleNamespace(get_current_runs=unimplemented, can_cancel_execution=can_cancel)

    run = SimpleNamespace(run_id="d1", tags={".dagster/grpc_info": '{"host": "code-location", "port": 4000}'})
    assert code_server_worker_status(run, client_factory=proxy(set())) == "NOT_FOUND"
    assert code_server_worker_status(run, client_factory=proxy({"d1"})) == "RUNNING"


def test_native_cancellation_is_not_silently_enabled(tmp_path, monkeypatch):
    from appsec_review.config import native_dagster
    config, (job,), _ = fixture(tmp_path)
    outcome = JobRunner(config).run(job)
    root = config.runtime.runs_dir / outcome["status"]["run_id"]
    monkeypatch.setattr(native_dagster, "native_execution_requested", lambda: True)
    plan = plan_repair(config, root, (job,), "none")
    assert not plan["admissible"]
    assert any("not commissioned" in reason for reason in plan["refusals"])


def test_checkpoint_reuse_is_never_implicit_on_a_new_attempt(tmp_path):
    config, (job,), calls = fixture(tmp_path)
    def fail(context):
        raise RuntimeError("transient")
    broken = replace(job, units=(*job.units, Unit("work.bad", fail)))
    with pytest.raises(RuntimeError):
        JobRunner(config).run(broken)
    root, = config.runtime.runs_dir.glob("????-??-??-????")
    JobRunner(config).run(job, run_id=root.name)
    assert len(calls) == 2


def test_plan_is_read_only_and_contains_exact_input_snapshots(tmp_path):
    config, (job,), _ = fixture(tmp_path)
    outcome = JobRunner(config).run(job)
    root = config.runtime.runs_dir / outcome["status"]["run_id"]
    before = {str(path.relative_to(root)): path.read_bytes() for path in root.rglob("*") if path.is_file()}
    plan = plan_repair(config, root, (job,), "none")
    after = {str(path.relative_to(root)): path.read_bytes() for path in root.rglob("*") if path.is_file()}
    assert before == after
    assert plan["attempt_snapshots"]["job_fixture"]["claim"]["sha256"]


@pytest.mark.parametrize("output", [
    {"terminal_status": "FAILED"}, {"retry_required": True}, {"path": "somewhere"},
    {"budget": {"spent": 1}}, {"value": "/attempt-owned/file"},
    {"terminal_status": 7}, {"terminal_status": ""},
])
def test_path_state_and_retriable_results_are_not_portable(output):
    from appsec_review.runtime.checkpoints import portable
    assert not portable(output)
    assert portable({"terminal_status": "COMPLETED_WITH_GAPS", "gaps": ["explicit missing coverage"]})


def test_safety_successor_waits_for_fresh_authorized_envelope(tmp_path):
    from uuid import uuid4
    from appsec_review.runtime.execution_safety import policy
    from appsec_review.runtime.repair import check_successor
    config, (job,), _ = fixture(tmp_path)
    outcome = JobRunner(config).run(job)
    root = config.runtime.runs_dir / outcome["status"]["run_id"]
    submission = {"source_commit": "a" * 40, "target_commit": "b" * 40, "configuration": {}}
    envelope = policy(str(uuid4()), submission)
    atomic_json(root / "data/configuration/execution-safety.json", envelope)
    atomic_json(config.runtime.metadata_dir / "dagster-safety" / f"{envelope['dagster_run_id']}.json", {
        "policy": envelope, "application_run_id": root.name, "status": "STOPPED",
        "active": {}, "completed_at": "fixture-completed", "cancellation": "NOT_REQUESTED"})
    assert not plan_repair(config, root, (job,), "none")["admissible"]
    plan = plan_repair(config, root, (job,), "none", successor=True)
    assert plan["admissible"]
    result = admit_repair(config, root, (job,), plan)
    successor = config.runtime.runs_dir / result["successor_run_id"]
    assert result["requires_execution_safety"]
    assert not (successor / "data/configuration/manifest.json").exists()
    for value in (None, envelope):
        with pytest.raises(ValueError, match="fresh authorized"):
            check_successor(config, successor, value)
    check_successor(config, successor, policy(str(uuid4()), submission))


def test_inspected_checkpoint_cannot_change_after_new_attempt_claim(tmp_path):
    config, (job,), _ = fixture(tmp_path)
    def fail(context):
        raise RuntimeError("failed")
    broken = replace(job, units=(*job.units, Unit("work.bad", fail)))
    runner = JobRunner(config)
    with pytest.raises(RuntimeError):
        runner.run(broken)
    root, = config.runtime.runs_dir.glob("????-??-??-????")
    plan = plan_repair(config, root, (broken,), "none")
    admit_repair(config, root, (broken,), plan)
    claim = runner.begin_attempt(broken, run_id=root.name)
    assert claim["unit_reuse"]["work.only"] == {
        "action": "RUN", "reason": "whole-job attempt; no prior cell reuse",
    }
    tampered = {**claim, "unit_reuse": {**claim["unit_reuse"], "work.only": {"action": "REUSE", "reason": "forced"}}}
    atomic_json(root / claim["attempt_path"] / "claim.json", tampered)
    with pytest.raises(ValueError, match="whole-job recovery"):
        runner.execute_or_reuse_unit(broken, tampered, "work.only")
    assert not (root / claim["attempt_path"] / "published.json").exists()


def test_repair_does_not_relabel_an_old_shared_computation_as_new_code(tmp_path):
    from appsec_review.runtime.datasets import artifact_only
    from appsec_review.storage.shared import RECEIPT_SCHEMA, SharedArtifacts, put_bytes, verify_receipt
    from appsec_review.runtime.release import digest
    config, (job,), _ = fixture(tmp_path)
    computed = []
    fingerprint = digest({"request": "same application inputs"})
    def implementation(version):
        def produce(unit):
            owner = SharedArtifacts.for_job(unit.job)
            hit = owner.lookup("fixture", fingerprint)
            if hit is None:
                computed.append(version)
                receipt = owner.computed("fixture", fingerprint, put_bytes(unit.job.run_root, str(version).encode()),
                                         computation={"request": "same application inputs"})
            else:
                _, receipt = hit
            return {"artifact": receipt}
        return produce
    declaration = artifact_only(
        "cache", "work", "inventory", RECEIPT_SCHEMA, "Fixture computations",
        artifacts=("data/jobs/job_fixture/attempts/*/shared/fixture/*.json",), reason="offline fixture")
    first_job = replace(job, units=(Unit("work.only", implementation(1)),), datasets=(declaration,))
    first = JobRunner(config).run(first_job)
    root = config.runtime.runs_dir / first["status"]["run_id"]
    (tmp_path / "release-src/shared.py").write_text("VERSION = 2\n")
    write_release(tmp_path, (job.job_id,))
    repaired = replace(first_job, units=(Unit("work.only", implementation(2)),))
    plan = plan_repair(config, root, (repaired,), "none")
    admit_repair(config, root, (repaired,), plan)
    result = JobRunner(config).run(repaired, run_id=root.name)
    receipt = verify_receipt(root, result["result"]["outputs"]["work.only"]["artifact"])
    assert (root / receipt["object"]["path"]).read_bytes() == b"2"
    assert computed == [1, 2]


def test_missing_original_release_evidence_rejects_predecessor_reuse(tmp_path):
    config, jobs, _ = fixture(tmp_path, ("job_a", "job_b"))
    edges = {"job_a": (), "job_b": ()}
    graph = GraphRunner(config, jobs, dependencies=edges)
    first = graph.run(target_root=tmp_path, source_fingerprint="none")
    root = config.runtime.runs_dir / first["run_id"]
    old_release = current_binding(root)["release"]
    (tmp_path / "release-src/job_b/job.py").write_text("VERSION = 2\n")
    write_release(tmp_path, (job.job_id for job in jobs))
    plan = plan_repair(config, root, jobs, "none", dependencies=edges)
    admit_repair(config, root, jobs, plan, dependencies=edges)
    (root / old_release["path"]).unlink()
    decisions = graph.plan(root.name, "none")
    assert decisions[0].action == "RUN"
    assert any("implementation release" in reason for reason in decisions[0].reasons)


def test_explicit_release_dependency_cannot_be_silently_missing(tmp_path):
    from appsec_review.runtime.release import build_release
    fixture(tmp_path)
    manifest = {"schema": "appsec-review/release-dependencies/1",
                "common": ["release-src/shared.py", "missing-runtime.lock"],
                "validators": ["release-src/validator.json"], "scripts": ["release-src/mounted.sh"],
                "job_pattern": "release-src/{job_id}/*.py"}
    with pytest.raises(ValueError, match="missing.*dependency"):
        build_release(tmp_path, manifest, ("job_fixture",))


def test_application_image_stages_declared_release_inputs():
    dockerfile = (Path(__file__).parents[1] / "deploy/dagster/Dockerfile").read_text()
    assert "COPY deploy/dagster/Dockerfile deploy/dagster/requirements*.txt ./deploy/dagster/" in dockerfile
    assert dockerfile.index("COPY deploy/dagster/Dockerfile") < dockerfile.index(
        "&& python -m appsec_review.runtime.release")


def test_compatible_shared_computation_survives_explicit_repair(tmp_path):
    from appsec_review.runtime.datasets import artifact_only
    from appsec_review.runtime.release import digest
    from appsec_review.storage.shared import RECEIPT_SCHEMA, SharedArtifacts, put_bytes, verify_receipt
    config, (upstream_job, consumer_job), _ = fixture(tmp_path, ("job_fixture", "job_consumer"))
    computations = []
    key = digest({"request": "stable"})
    def produce(unit):
        owner = SharedArtifacts.for_job(unit.job)
        hit = owner.lookup("fixture", key)
        if hit is None:
            computations.append((unit.job.config.job_id, unit.job.attempt_id))
            ref = owner.computed("fixture", key, put_bytes(unit.job.run_root, b"stable"),
                                 computation={"request": "stable"})
        else:
            _, ref = hit
        return {"artifact": ref}
    up_decl = artifact_only(
        "cache", "work", "inventory", RECEIPT_SCHEMA, "Fixture computations",
        artifacts=("data/jobs/job_fixture/attempts/*/shared/fixture/*.json",), reason="offline fixture")
    down_decl = artifact_only(
        "cache", "work", "inventory", RECEIPT_SCHEMA, "Fixture computations",
        artifacts=("data/jobs/job_consumer/attempts/*/shared/fixture/*.json",), reason="offline fixture")
    upstream_job = replace(upstream_job, units=(Unit("work.only", produce),), datasets=(up_decl,))
    from appsec_review.runtime.contracts import InputRequirement, JobContract
    consumer_job = replace(
        consumer_job,
        units=(Unit("work.only", produce),),
        datasets=(down_decl,),
        consumes=(upstream_job.job_id,),
        contract=JobContract(inputs=(InputRequirement(upstream_job.job_id, "handoff", "appsec-review/job-handoff/2"),)),
    )
    runner = JobRunner(config)
    first_up = runner.run(upstream_job)
    root = config.runtime.runs_dir / first_up["status"]["run_id"]
    first_attempt_bytes = (Path(first_up["attempt_root"]) / "handoff.json").read_bytes()
    same_plan = plan_repair(config, root, (upstream_job, consumer_job), "none", force_from=upstream_job.job_id)
    admit_repair(config, root, (upstream_job, consumer_job), same_plan)
    second_up = runner.run(upstream_job, run_id=root.name)
    assert verify_receipt(root, second_up["result"]["outputs"]["work.only"]["artifact"])["mode"] == "computed"
    assert computations == [("job_fixture", "attempt_0001"), ("job_fixture", "attempt_0002")]
    assert (Path(first_up["attempt_root"]) / "handoff.json").read_bytes() == first_attempt_bytes
    pins = {upstream_job.job_id: second_up["handoff_sha256"]}
    first_down = runner.run(consumer_job, run_id=root.name, upstream_handoffs=pins)
    down_plan = plan_repair(config, root, (upstream_job, consumer_job), "none", force_from=consumer_job.job_id)
    admit_repair(config, root, (upstream_job, consumer_job), down_plan)
    second_down = runner.run(consumer_job, run_id=root.name, upstream_handoffs=pins)
    for outcome in (first_down, second_down):
        receipt = verify_receipt(root, outcome["result"]["outputs"]["work.only"]["artifact"])
        assert receipt["mode"] == "reused"
        assert receipt["producer_receipt"] == second_up["result"]["outputs"]["work.only"]["artifact"]
    assert computations == [("job_fixture", "attempt_0001"), ("job_fixture", "attempt_0002")]


def test_publication_refuses_incompatible_receipt_even_when_lookup_is_bypassed(tmp_path):
    from appsec_review.runtime.datasets import artifact_only
    from appsec_review.runtime.release import digest
    from appsec_review.storage.shared import RECEIPT_SCHEMA, SharedArtifacts, put_bytes, verify_receipt
    config, (job,), _ = fixture(tmp_path)
    key = digest({"request": "stable"})
    def original(unit):
        ref = SharedArtifacts.for_job(unit.job).computed(
            "fixture", key, put_bytes(unit.job.run_root, b"old"), computation={"request": "stable"})
        return {"artifact": ref}
    declaration = artifact_only(
        "cache", "work", "inventory", RECEIPT_SCHEMA, "Fixture computations",
        artifacts=("data/jobs/job_fixture/attempts/*/shared/fixture/*.json",), reason="offline fixture")
    job = replace(job, units=(Unit("work.only", original),), datasets=(declaration,))
    first = JobRunner(config).run(job)
    root = config.runtime.runs_dir / first["status"]["run_id"]
    producer_ref = first["result"]["outputs"]["work.only"]["artifact"]
    producer = verify_receipt(root, producer_ref)
    (tmp_path / "release-src/shared.py").write_text("VERSION = 2\n")
    write_release(tmp_path, (job.job_id,))
    def bypass(unit):
        _, ref = SharedArtifacts.for_job(unit.job)._record(
            "fixture", key, producer["object"], computation=producer["computation"],
            mode="reused", producer=producer_ref)
        return {"artifact": ref}
    changed = replace(job, units=(Unit("work.only", bypass),))
    plan = plan_repair(config, root, (changed,), "none")
    admit_repair(config, root, (changed,), plan)
    with pytest.raises(ValueError, match="incompatible"):
        JobRunner(config).run(changed, run_id=root.name)
    assert not (root / "data/jobs/job_fixture/attempts/attempt_0002/published.json").exists()
    assert json.loads((root / "data/jobs/job_fixture/latest.json").read_bytes())["handoff_sha256"] == first["handoff_sha256"]


def test_shared_producer_change_invalidates_its_real_consumer_not_an_independent_job(tmp_path):
    from appsec_review.runtime.datasets import artifact_only
    from appsec_review.runtime.release import digest
    from appsec_review.storage.shared import RECEIPT_SCHEMA, SharedArtifacts, put_bytes
    config, jobs, _ = fixture(tmp_path, ("job_a", "job_b", "job_c"))
    key = digest({"request": "shared calculation"})
    def shared(unit):
        owner = SharedArtifacts.for_job(unit.job)
        hit = owner.lookup("fixture", key)
        ref = (hit[1] if hit is not None else owner.computed(
            "fixture", key, put_bytes(unit.job.run_root, b"value"), computation={"request": "shared calculation"}))
        return {"artifact": ref}
    measured = []
    for index, job in enumerate(jobs[:2]):
        declaration = artifact_only(
            "cache", "work", "inventory", RECEIPT_SCHEMA, "Fixture computations",
            artifacts=(f"data/jobs/{job.job_id}/attempts/*/shared/fixture/*.json",), reason="offline fixture")
        from appsec_review.runtime.contracts import InputRequirement, JobContract
        measured.append(replace(
            job, units=(Unit("work.only", shared),), datasets=(declaration,),
            consumes=("job_a",) if index == 1 else (),
            contract=JobContract(inputs=(InputRequirement("job_a", "handoff", "appsec-review/job-handoff/2"),)) if index == 1 else JobContract(),
        ))
    measured.append(jobs[2])
    edges = {"job_a": (), "job_b": ("job_a",), "job_c": ()}
    graph = GraphRunner(config, measured, dependencies=edges)
    first = graph.run(target_root=tmp_path, source_fingerprint="none")
    (tmp_path / "release-src/job_a/job.py").write_text("VERSION = 2\n")
    write_release(tmp_path, (job.job_id for job in jobs))
    decisions = graph.plan(first["run_id"], "none")
    assert [item.action for item in decisions] == ["RUN", "INVALIDATE", "REUSE"]
    assert any("cached computation from job_a" in reason for reason in decisions[1].reasons)


def test_a_rerun_producer_publishes_an_equivalent_handoff_and_descendants_inherit_the_identity(tmp_path):
    config, jobs, _ = fixture(tmp_path, ("job_a", "job_b"))
    dependencies = {"job_a": (), "job_b": ("job_a",)}
    graph = GraphRunner(config, jobs, dependencies=dependencies)
    first = graph.run(target_root=tmp_path, source_fingerprint="none")
    root = config.runtime.runs_dir / first["run_id"]
    def accepted(job_id):
        pointer = json.loads((root / f"data/jobs/{job_id}/latest.json").read_bytes())
        return json.loads((root / pointer["handoff_path"]).read_bytes())
    a1, b1 = accepted("job_a"), accepted("job_b")
    assert len(a1["content_sha256"]) == 64 and len(b1["content_sha256"]) == 64
    assert a1["content_sha256"] != b1["content_sha256"]
    second = graph.run(target_root=tmp_path, source_fingerprint="none", run_id=first["run_id"], force_from="job_a")
    a2, b2 = accepted("job_a"), accepted("job_b")
    assert a2["attempt_id"] != a1["attempt_id"] and second["jobs"]["job_a"]["handoff_sha256"] != first["jobs"]["job_a"]["handoff_sha256"]
    # Same evidence, new attempt: the file hash differs, the content identity does not, so the
    # revalidated descendant keeps its accepted attempt and its older, equivalent pin.
    assert a2["content_sha256"] == a1["content_sha256"]
    assert second["jobs"]["job_b"]["revalidation"] == "REUSE" and b2 == b1


def _accepted_handoff_of(root, job_id):
    pointer = json.loads((root / f"data/jobs/{job_id}/latest.json").read_bytes())
    return json.loads((root / pointer["handoff_path"]).read_bytes())


def test_unchanged_descendants_are_revalidated_and_reused_when_the_upstream_republishes_equivalent_evidence(tmp_path):
    config, jobs, calls = fixture(tmp_path, ("job_a", "job_b", "job_c"))
    dependencies = {"job_a": (), "job_b": ("job_a",), "job_c": ("job_b",)}
    graph = GraphRunner(config, jobs, dependencies=dependencies)
    first = graph.run(target_root=tmp_path, source_fingerprint="none")
    root = config.runtime.runs_dir / first["run_id"]
    before = {job_id: _accepted_handoff_of(root, job_id) for job_id in ("job_b", "job_c")}
    (tmp_path / "release-src/job_a/job.py").write_text("VERSION = 2\n")
    write_release(tmp_path, (job.job_id for job in jobs))
    plan = plan_repair(config, root, jobs, "none", dependencies=dependencies)
    assert plan["admissible"] is True, plan["refusals"]
    assert [item["action"] for item in plan["decisions"]] == ["RUN", "REVALIDATE", "REVALIDATE"]
    for item in plan["decisions"][1:]:
        assert item["handoff_sha256"] == json.loads(
            (root / f"data/jobs/{item['job_id']}/latest.json").read_bytes())["handoff_sha256"]
    admit_repair(config, root, jobs, plan, dependencies=dependencies)
    second = graph.run(target_root=tmp_path, source_fingerprint="none", run_id=first["run_id"])
    assert [item["action"] for item in second["decisions"]] == ["RUN", "REVALIDATE", "REVALIDATE"]
    assert second["jobs"]["job_b"]["revalidation"] == second["jobs"]["job_c"]["revalidation"] == "REUSE"
    assert len(calls) == 4  # only job_a executed again
    after_a = _accepted_handoff_of(root, "job_a")
    for job_id in ("job_b", "job_c"):
        # Not rewritten: same accepted attempt, same pins to the older (equivalent) producer attempt.
        assert _accepted_handoff_of(root, job_id) == before[job_id]
        assert len(list((root / f"data/jobs/{job_id}/attempts").iterdir())) == 1
    record = json.loads((root / "data/jobs/job_b/attempts/attempt_0001/revalidation.json").read_bytes())
    assert record["schema"] == "appsec-review/attempt-revalidation/1"
    assert record["producers"]["job_a"]["equivalence"] == "equivalent_content"
    assert record["producers"]["job_a"]["pinned_handoff_sha256"] == before["job_b"]["upstream_handoff_sha256"]["job_a"]
    assert record["producers"]["job_a"]["current_handoff_sha256"] == second["jobs"]["job_a"]["handoff_sha256"]
    assert record["producers"]["job_a"]["content_sha256"] == after_a["content_sha256"]
    assert after_a["attempt_id"] == "attempt_0002"
    events = [json.loads(line) for line in (root / "data/logs/pipeline.jsonl").read_text().splitlines()]
    assert [event["job_id"] for event in events if event["event_type"] == "REVALIDATED"] == ["job_b", "job_c"]


@pytest.mark.parametrize("output", [{"value": 7, "terminal_status": "NOT_APPLICABLE"}, {"value": 8}],
                         ids=["interchange-key", "unit-result-only"])
def test_revalidated_descendant_runs_when_the_upstream_evidence_differs(tmp_path, output):
    config, jobs, calls = fixture(tmp_path, ("job_a", "job_b"))
    dependencies = {"job_a": (), "job_b": ("job_a",)}
    first = GraphRunner(config, jobs, dependencies=dependencies).run(target_root=tmp_path, source_fingerprint="none")
    root = config.runtime.runs_dir / first["run_id"]
    def produce_not_applicable(context):
        calls.append(("job_a", context.unit_id, context.job.attempt_id))
        return dict(output)
    changed = replace(jobs[0], handler=produce_not_applicable, units=(Unit("work.only", produce_not_applicable),))
    (tmp_path / "release-src/job_a/job.py").write_text("VERSION = 2\n")
    write_release(tmp_path, (job.job_id for job in jobs))
    plan = plan_repair(config, root, (changed, jobs[1]), "none", dependencies=dependencies)
    assert [item["action"] for item in plan["decisions"]] == ["RUN", "REVALIDATE"]
    admit_repair(config, root, (changed, jobs[1]), plan, dependencies=dependencies)
    second = GraphRunner(config, (changed, jobs[1]), dependencies=dependencies).run(
        target_root=tmp_path, source_fingerprint="none", run_id=first["run_id"])
    assert second["jobs"]["job_b"]["revalidation"] == "RUN"
    assert len(list((root / "data/jobs/job_b/attempts").iterdir())) == 2
    assert not (root / "data/jobs/job_b/attempts/attempt_0001/revalidation.json").exists()
    assert len(calls) == 4


def test_revalidated_job_whose_own_identity_changed_is_invalidated_with_its_reason(tmp_path):
    config, jobs, _ = fixture(tmp_path, ("job_a", "job_b"))
    dependencies = {"job_a": (), "job_b": ("job_a",)}
    first = GraphRunner(config, jobs, dependencies=dependencies).run(target_root=tmp_path, source_fingerprint="none")
    root = config.runtime.runs_dir / first["run_id"]
    for job_id in ("job_a", "job_b"):
        (tmp_path / f"release-src/{job_id}/job.py").write_text("VERSION = 2\n")
    write_release(tmp_path, (job.job_id for job in jobs))
    plan = plan_repair(config, root, jobs, "none", dependencies=dependencies)
    assert [item["action"] for item in plan["decisions"]] == ["RUN", "INVALIDATE"]
    assert plan["decisions"][1]["reasons"][0] == "transitive downstream invalidation"
    assert "implementation identity changed" in plan["decisions"][1]["reasons"]
    assert plan["decisions"][1]["handoff_sha256"] is None


def test_revalidation_requires_an_admitted_decision_and_equivalence_of_every_pin(tmp_path):
    from appsec_review.runtime.equivalence import equivalent_upstreams
    config, jobs, calls = fixture(tmp_path, ("job_a", "job_b", "job_c"))
    dependencies = {"job_a": (), "job_b": (), "job_c": ("job_a", "job_b")}
    graph = GraphRunner(config, jobs, dependencies=dependencies)
    first = graph.run(target_root=tmp_path, source_fingerprint="none")
    root = config.runtime.runs_dir / first["run_id"]
    pins = json.loads((root / "data/jobs/job_c/attempts/attempt_0001/claim.json").read_bytes())["upstream_handoffs"]
    (tmp_path / "release-src/job_a/job.py").write_text("VERSION = 2\n")
    write_release(tmp_path, (job.job_id for job in jobs))
    plan = plan_repair(config, root, jobs, "none", dependencies=dependencies)
    assert [item["action"] for item in plan["decisions"]] == ["RUN", "REUSE", "REVALIDATE"]
    admit_repair(config, root, jobs, plan, dependencies=dependencies)
    runner = JobRunner(config)
    rerun = runner.run(jobs[0], run_id=first["run_id"], target_root=tmp_path, source_fingerprint="none")
    current = {**pins, "job_a": rerun["handoff_sha256"]}
    assert current != pins
    # The admitted REVALIDATE decision and equivalent pins reuse the attempt without an explicit flag.
    reused = runner.begin_or_reuse_attempt(jobs[2], run_id=first["run_id"], target_root=tmp_path,
                                           source_fingerprint="none", upstream_handoffs=current)
    assert reused["reused"] is True and reused["attempt_id"] == "attempt_0001"
    assert reused["upstream_handoffs"] == pins  # the claim keeps the older, equivalent pins
    # A pin that is not equivalent (no such accepted handoff) or a missing producer means a fresh attempt.
    assert equivalent_upstreams(root, pins, {**current, "job_b": "0" * 64}) is None
    assert equivalent_upstreams(root, pins, {"job_a": current["job_a"]}) is None
    assert equivalent_upstreams(root, pins, current)["job_b"]["equivalence"] == "identical_handoff"
    before = len(calls)
    fresh = runner.begin_or_reuse_attempt(jobs[2], run_id=first["run_id"], target_root=tmp_path,
                                          source_fingerprint="none", upstream_handoffs={"job_a": current["job_a"]})
    assert not fresh.get("reused") and fresh["attempt_id"] != "attempt_0001"
    assert len(calls) == before


def test_a_pinned_handoff_without_a_content_identity_is_never_equivalent(tmp_path):
    from appsec_review.runtime.equivalence import equivalent_upstreams
    config, jobs, _ = fixture(tmp_path, ("job_a", "job_b"))
    dependencies = {"job_a": (), "job_b": ("job_a",)}
    first = GraphRunner(config, jobs, dependencies=dependencies).run(target_root=tmp_path, source_fingerprint="none")
    root = config.runtime.runs_dir / first["run_id"]
    pins = json.loads((root / "data/jobs/job_b/attempts/attempt_0001/claim.json").read_bytes())["upstream_handoffs"]
    rerun = JobRunner(config).run(jobs[0], run_id=first["run_id"], target_root=tmp_path, source_fingerprint="none",
                                  trigger="manual")
    current = {"job_a": rerun["handoff_sha256"]}
    assert equivalent_upstreams(root, pins, current)["job_a"]["equivalence"] == "equivalent_content"
    # Strip the identity from the pinned (older) handoff as a handoff predating the field would lack it.
    path = root / "data/jobs/job_a/attempts/attempt_0001/handoff.json"
    handoff = json.loads(path.read_bytes())
    del handoff["content_sha256"]
    path.write_bytes(canonical_json(handoff))
    stripped = {"job_a": __import__("hashlib").sha256(path.read_bytes()).hexdigest()}
    assert equivalent_upstreams(root, stripped, current) is None


def _dataset(job_id):
    from appsec_review.runtime.datasets import artifact_only
    from appsec_review.storage.shared import RECEIPT_SCHEMA
    return artifact_only(
        "cache", "work", "inventory", RECEIPT_SCHEMA, "Fixture computations",
        artifacts=(f"data/jobs/{job_id}/attempts/*/shared/fixture/*.json",), reason="offline fixture")


def _contract(**fields):
    from appsec_review.runtime.contracts import JobContract
    return JobContract(**fields)


def _input(producer):
    from appsec_review.interchange import HANDOFF_SCHEMA
    from appsec_review.runtime.contracts import InputRequirement
    return InputRequirement(producer=producer, output_kind="handoff", schema=HANDOFF_SCHEMA)


@pytest.mark.parametrize("change", ["added-dataset", "added-input"])
def test_compatible_dataset_contract_widening_forces_only_the_changed_job(tmp_path, change):
    config, jobs, _ = fixture(tmp_path, ("job_a", "job_b", "job_c"))
    dependencies = {"job_a": (), "job_b": ("job_a",), "job_c": ()}
    before = replace(jobs[1], contract=_contract()) if change == "added-input" else jobs[1]
    graph = GraphRunner(config, (jobs[0], before, jobs[2]), dependencies=dependencies)
    first = graph.run(target_root=tmp_path, source_fingerprint="none")
    root = config.runtime.runs_dir / first["run_id"]
    after = (replace(before, contract=_contract(inputs=(_input("job_a"),))) if change == "added-input"
             else replace(before, datasets=(_dataset("job_b"),)))
    plan = plan_repair(config, root, (jobs[0], after, jobs[2]), "none", dependencies=dependencies)
    assert plan["admissible"] is True, plan["refusals"]
    assert [item["action"] for item in plan["decisions"]] == ["REUSE", "RUN", "REUSE"]
    assert "dataset contract identity changed" in plan["decisions"][1]["reasons"]
    assert canonical_json(plan) == canonical_json(
        plan_repair(config, root, (jobs[0], after, jobs[2]), "none", dependencies=dependencies))


@pytest.mark.parametrize("accepted", [False, True], ids=["failed", "accepted"])
@pytest.mark.parametrize("change", ["added-dataset", "added-input"])
def test_compatible_widening_admits_an_invalidated_fresh_attempt(tmp_path, accepted, change):
    config, jobs, _ = fixture(tmp_path, ("job_a", "job_b"))
    dependencies = {"job_a": (), "job_b": ("job_a",)}
    before = replace(jobs[1], contract=_contract()) if change == "added-input" else jobs[1]
    runner = JobRunner(config)
    first = runner.run(jobs[0], target_root=tmp_path, source_fingerprint="none")
    root = config.runtime.runs_dir / first["status"]["run_id"]
    upstream = {} if change == "added-input" else {"job_a": first["handoff_sha256"]}
    if accepted:
        runner.run(before, run_id=root.name, target_root=tmp_path, source_fingerprint="none",
                   upstream_handoffs=upstream)
    else:
        def fail(context):
            raise RuntimeError("fixture producer failed")
        with pytest.raises(RuntimeError, match="partial failure"):
            runner.run(replace(before, units=(Unit("work.only", fail),)), run_id=root.name,
                       target_root=tmp_path, source_fingerprint="none", upstream_handoffs=upstream)
    claim_path = root / "data/jobs/job_b/attempts/attempt_0001/claim.json"
    old_claim = claim_path.read_bytes()
    assert (root / "data/jobs/job_b/latest.json").exists() is accepted
    (tmp_path / "release-src/job_a/job.py").write_text("VERSION = 2\n")
    write_release(tmp_path, (job.job_id for job in jobs))
    after = (replace(before, contract=_contract(inputs=(_input("job_a"),))) if change == "added-input"
             else replace(before, datasets=(_dataset("job_b"),)))

    plan = plan_repair(config, root, (jobs[0], after), "none", dependencies=dependencies)

    assert [item["action"] for item in plan["decisions"]] == ["RUN", "INVALIDATE"]
    decision = plan["decisions"][1]
    assert decision["handoff_sha256"] is None
    assert ("dataset contract identity changed" if accepted else "no accepted handoff") in decision["reasons"]
    assert plan["admissible"] is True, plan["refusals"]
    binding = admit_repair(config, root, (jobs[0], after), plan, dependencies=dependencies)
    assert binding["repair"]
    resumed = GraphRunner(config, (jobs[0], after), dependencies=dependencies).run(
        target_root=tmp_path, source_fingerprint="none", run_id=root.name)
    assert resumed["jobs"]["job_b"]["handoff"]["attempt_id"] == "attempt_0002"
    assert claim_path.read_bytes() == old_claim


@pytest.mark.parametrize("invalidate", [False, True], ids=["unchanged-ancestor", "rerun-ancestor"])
@pytest.mark.parametrize("change", ["removed-dataset", "edited-dataset", "removed-input", "changed-flag",
                                    "contract-added"])
def test_incompatible_dataset_contract_change_refuses_the_plan(tmp_path, change, invalidate):
    config, jobs, _ = fixture(tmp_path, ("job_a", "job_b"))
    dependencies = {"job_a": (), "job_b": ("job_a",)}
    if change == "removed-dataset":
        before, after = replace(jobs[1], datasets=(_dataset("job_b"),)), jobs[1]
    elif change == "edited-dataset":
        before = replace(jobs[1], datasets=(_dataset("job_b"),))
        after = replace(jobs[1], datasets=(replace(_dataset("job_b"), description="Edited"),))
    elif change == "removed-input":
        before = replace(jobs[1], contract=_contract(inputs=(_input("job_a"),)))
        after = replace(jobs[1], contract=_contract())
    elif change == "changed-flag":
        before = replace(jobs[1], contract=_contract())
        after = replace(jobs[1], contract=_contract(propagate_handoff=False))
    else:
        before, after = jobs[1], replace(jobs[1], contract=_contract())
    first = GraphRunner(config, (jobs[0], before), dependencies=dependencies).run(
        target_root=tmp_path, source_fingerprint="none")
    root = config.runtime.runs_dir / first["run_id"]
    plan = plan_repair(config, root, (jobs[0], after), "none", dependencies=dependencies,
                       force_from="job_a" if invalidate else None)
    if invalidate and change in {"removed-dataset", "edited-dataset"}:
        assert plan["decisions"][1]["action"] == "INVALIDATE"
    assert plan["admissible"] is False
    assert "unsupported dataset compatibility change for job_b" in plan["refusals"]
    assert not any("job_a" in refusal for refusal in plan["refusals"])
    with pytest.raises(ValueError, match="repair refused"):
        admit_repair(config, root, (jobs[0], after), plan, dependencies=dependencies)


@pytest.mark.parametrize("revalidate", [False, True], ids=["reuse", "revalidate"])
def test_widened_dataset_contract_refuses_a_plan_that_would_reuse_the_old_attempt(tmp_path, monkeypatch, revalidate):
    config, jobs, _ = fixture(tmp_path, ("job_a", "job_b"))
    dependencies = {"job_a": (), "job_b": ("job_a",)}
    first = GraphRunner(config, jobs, dependencies=dependencies).run(target_root=tmp_path, source_fingerprint="none")
    root = config.runtime.runs_dir / first["run_id"]
    widened = replace(jobs[1], datasets=(_dataset("job_b"),))
    # Even a planner that overlooked the contract change cannot admit reuse of the narrower attempt.
    original = ResumePlanner._accepted
    def overlooking(self, job, upstream, *args, **kwargs):
        reasons, handoff_hash = original(self, job, upstream, *args, **kwargs)
        return [reason for reason in reasons if reason != "dataset contract identity changed"], handoff_hash
    monkeypatch.setattr(ResumePlanner, "_accepted", overlooking)
    plan = plan_repair(config, root, (jobs[0], widened), "none", dependencies=dependencies,
                       force_from="job_a" if revalidate else None)
    assert [item["action"] for item in plan["decisions"]] == (
        ["RUN", "REVALIDATE"] if revalidate else ["REUSE", "REUSE"])
    assert plan["admissible"] is False
    assert "dataset contract of job_b changed but its accepted attempt would be reused" in plan["refusals"]
    with pytest.raises(ValueError, match="repair refused"):
        admit_repair(config, root, (jobs[0], widened), plan, dependencies=dependencies)


def test_named_cache_cannot_hide_an_incompatible_producer_as_legacy(tmp_path):
    from appsec_review.runtime.datasets import artifact_only
    from appsec_review.storage.shared import RECEIPT_SCHEMA, SharedArtifacts
    config, (job,), _ = fixture(tmp_path)
    def build(unit):
        path = unit.job.run_root / "data/indices/fixture.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('{"value": 1}\n')
        return {"artifact": SharedArtifacts.for_job(unit.job).named(
            "index-shard", path, computed=True, computation={"request": "fixture"})}
    declaration = artifact_only(
        "cache", "work", "inventory", RECEIPT_SCHEMA, "Fixture computations",
        artifacts=("data/jobs/job_fixture/attempts/*/shared/index-shard/*.json",), reason="offline fixture")
    job = replace(job, units=(Unit("work.only", build),), datasets=(declaration,))
    first = JobRunner(config).run(job)
    root = config.runtime.runs_dir / first["status"]["run_id"]
    (tmp_path / "release-src/shared.py").write_text("VERSION = 2\n")
    write_release(tmp_path, (job.job_id,))
    def reuse(unit):
        return {"artifact": SharedArtifacts.for_job(unit.job).named(
            "index-shard", root / "data/indices/fixture.json", computed=False,
            computation={"request": "fixture"})}
    changed = replace(job, units=(Unit("work.only", reuse),))
    plan = plan_repair(config, root, (changed,), "none")
    admit_repair(config, root, (changed,), plan)
    with pytest.raises(RuntimeError, match="regenerate"):
        JobRunner(config).run(changed, run_id=root.name)
    assert not (root / "data/jobs/job_fixture/attempts/attempt_0002/published.json").exists()

def test_partial_repair_publication_does_not_change_binding(tmp_path, monkeypatch):
    import appsec_review.runtime.repair as repair
    config, (job,), _ = fixture(tmp_path)
    result = JobRunner(config).run(job)
    root = config.runtime.runs_dir / result["status"]["run_id"]
    old = current_binding(root)
    plan = plan_repair(config, root, (job,), "none", force_from=job.job_id)
    def interrupted(*args, **kwargs):
        raise OSError("admission commit interrupted")
    monkeypatch.setattr(repair, "atomic_json", interrupted)
    with pytest.raises(OSError):
        admit_repair(config, root, (job,), plan)
    assert current_binding(root) == old


def test_cli_can_force_post_index_jobs_and_exposes_nonexecuting_recovery():
    from appsec_review.cli import POST_INDEX_JOB_IDS, parser
    for job_id in POST_INDEX_JOB_IDS:
        args = parser().parse_args(["plan-resume", "--run-id", "2026-11-06-0001",
                                    "--target", ".", "--force-from", job_id])
        assert args.force_from == job_id
    assert parser().parse_args(["failure-replay", "--run-id", "2026-11-06-0001",
                                "--job-id", "job_fixture", "--attempt-id", "attempt_0001"]).command == "failure-replay"


def test_plan_repair_shares_validation_scope_without_rehashing_shared_artifacts(tmp_path, monkeypatch):
    import appsec_review.storage.validation as validation
    from appsec_review.storage.atomic import file_sha256 as raw_sha256

    config, jobs, _ = fixture(tmp_path, ("job_a", "job_b", "job_c", "job_d"))
    dependencies = {"job_a": (), "job_b": ("job_a",), "job_c": ("job_a",), "job_d": ("job_b", "job_c")}
    graph = GraphRunner(config, jobs, dependencies=dependencies)
    first = graph.run(target_root=tmp_path, source_fingerprint="none")
    root = config.runtime.runs_dir / first["run_id"]

    hashed: list[Path] = []
    def counted(candidate: Path) -> str:
        hashed.append(Path(candidate))
        return raw_sha256(candidate)
    monkeypatch.setattr(validation, "file_sha256", counted)

    plan = plan_repair(config, root, jobs, "none", force_from="job_b", dependencies=dependencies)
    assert plan["admissible"] is True
    job_a_claim = next(p for p in (root / "data/jobs/job_a/attempts").glob("*/claim.json"))
    assert hashed.count(job_a_claim) == 1
def test_crashed_dagster_worker_across_reboot_or_container_recreation_accepts_verified_dispatch_stop(tmp_path):
    """A hard crash or reboot kills the step process before worker_scope marks its record EXITED and
    changes boot_id/pid_namespace on recovery. Regression for smoke-cpp run 2026-11-29-0001, dispatch
    7514e7a2, where verify-repair-stop succeeded after a host reboot during job_final_publication_gate
    but stopped_reasons still refused parent re-execution with unverified host or PID namespace."""
    from appsec_review.runtime.repair import WORKER_PROTOCOL
    from appsec_review.storage.shared import immutable_bytes

    config, (job,), _ = fixture(tmp_path)
    outcome = JobRunner(config).run(job)
    root = config.runtime.runs_dir / outcome["status"]["run_id"]
    dispatch_id = "7514e7a2-6a4f-44ef-9c39-2e374bf38383"
    atomic_json(root / "data/recovery/workers/crashed.json", {
        "schema": WORKER_PROTOCOL,
        "pid": 38075,
        "process_identity": "prior-boot-id:44517854",
        "status": "ACTIVE",
        "preparing_job": None,
        "dispatch": dispatch_id,
        "pid_namespace": "pid:[prior-container-ns]",
    })
    unverified = "worker belongs to an unverified host or PID namespace"
    assert unverified in stopped_reasons(config, root)

    # Non-Dagster workers without a dispatch remain refused even if a dispatch receipt exists.
    atomic_json(root / "data/recovery/workers/local-orphan.json", {
        "schema": WORKER_PROTOCOL,
        "pid": 38076,
        "process_identity": "prior-boot-id:44517855",
        "status": "ACTIVE",
        "preparing_job": None,
        "dispatch": None,
        "pid_namespace": "pid:[prior-container-ns]",
    })
    immutable_bytes(
        root,
        f"data/recovery/dispatches/{dispatch_id}.json",
        canonical_json({
            "schema": "appsec-review/verified-dispatch-stop/1",
            "run_id": root.name,
            "dispatch_id": dispatch_id,
            "terminal": True,
            "worker_status": "NOT_FOUND",
        }),
    )
    assert unverified in stopped_reasons(config, root)

    (root / "data/recovery/workers/local-orphan.json").unlink()
    assert stopped_reasons(config, root) == ()
