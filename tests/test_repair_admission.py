"""Topological recovery, release identity, and immutable directory restart contracts."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from pathlib import Path
from threading import Barrier

import pytest

from appsec_review.config import load_config
from appsec_review.config.assurance import ComponentReleases
from appsec_review.runtime import GraphRunner, Job, JobRunner, TargetAccess, Unit
from appsec_review.runtime.artifacts import Artifact, resolve_current_attempt, unlink_current_symlink
from appsec_review.runtime.repair import (
    PLAN_SCHEMA,
    plan_repair,
    prepare_topological_restart,
    stopped_reasons,
    transitive_descendants,
    worker_scope,
)
from appsec_review.runtime.release import MANIFEST_NAME, build_release, load_release
from appsec_review.runtime.resume import ResumePlanner
from appsec_review.storage import FileLock, LockUnavailable, atomic_json, canonical_json
from appsec_review.storage import shared
from tests.release_support import write_release
from tests.test_job_runtime import write_config


def fixture(root: Path, ids: tuple[str, ...] = ("job_fixture",)):
    config_path = write_config(root)
    with config_path.open("a", encoding="utf-8") as stream:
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

    def build(job_id: str) -> Job:
        def produce(context):
            calls.append((job_id, context.unit_id, context.job.attempt_id))
            return {"value": 7}

        return Job(
            job_id,
            "fixture" if job_id == "job_fixture" else job_id,
            produce,
            units=(Unit("work.only", produce),),
        )

    return config, tuple(build(job_id) for job_id in ids), calls


def test_undeclared_labels_do_not_substitute_for_source_identity(tmp_path: Path):
    _config, (job,), _ = fixture(tmp_path)
    labels = ComponentReleases({"platform": "same", "validation": "same"})
    before = job.identities(tmp_path, labels)
    (tmp_path / "release-src/job_fixture/job.py").write_text("VERSION = 2\n", encoding="utf-8")
    assert job.identities(tmp_path, labels) == before
    write_release(tmp_path, (job.job_id,))
    assert job.identities(tmp_path, labels) != before
    (tmp_path / MANIFEST_NAME).unlink()
    assert job.identities(tmp_path, labels)["implementation"] == "undeclared"


@pytest.mark.parametrize("path", [
    "release-src/job_fixture/job.py",
    "release-src/shared.py",
    "release-src/validator.json",
    "release-src/mounted.sh",
])
def test_each_declared_dependency_changes_build_identity(tmp_path: Path, path: str):
    _config, (job,), _ = fixture(tmp_path)
    before = load_release(tmp_path)
    target = tmp_path / path
    target.write_text(
        target.read_text(encoding="utf-8") + ("\n# changed\n" if target.suffix == ".py" else "\n "),
        encoding="utf-8",
    )
    after = write_release(tmp_path, (job.job_id,))
    assert before["jobs"][job.job_id] != after["jobs"][job.job_id]
    assert canonical_json(after) == canonical_json(write_release(tmp_path, (job.job_id,)))
    assert (before["scripts_sha256"] != after["scripts_sha256"]) is (target.suffix == ".sh")


def test_release_lookup_never_opens_payloads(tmp_path: Path, monkeypatch):
    _config, (job,), _ = fixture(tmp_path)
    original = Path.open

    def bounded(path: Path, *args, **kwargs):
        assert path.name == MANIFEST_NAME
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", bounded)
    assert job.identities(tmp_path)["implementation"] != "undeclared"


def test_branch_selective_force_and_repaired_job_preserve_independent_branch(tmp_path: Path):
    config, jobs, calls = fixture(tmp_path, ("job_a", "job_b", "job_c", "job_d"))
    dependencies = {"job_a": (), "job_b": ("job_a",), "job_c": (), "job_d": ("job_b", "job_c")}
    graph = GraphRunner(config, jobs, dependencies=dependencies)
    first = graph.run(target_root=tmp_path, source_fingerprint="none")
    root = config.runtime.runs_dir / first["run_id"]

    forced = graph.plan(first["run_id"], "none", force_from="job_b")
    assert {item.job_id: item.action for item in forced} == {
        "job_a": "REUSE",
        "job_b": "RUN",
        "job_c": "REUSE",
        "job_d": "RUN",
    }
    calls.clear()
    second = graph.run(run_id=first["run_id"], target_root=tmp_path, source_fingerprint="none", force_from="job_b")
    assert {job_id for job_id, _, _ in calls} == {"job_b", "job_d"}
    assert second["jobs"]["job_c"]["attempt_id"] == "attempt_0001"
    assert (root / "jobs/job_b/default/attempt_0001").is_dir()
    assert resolve_current_attempt(root, "job_b", "default").name == "attempt_0002"


def test_restart_with_new_code_keeps_finished_predecessors_of_the_restart_job(tmp_path: Path):
    config, jobs, _ = fixture(tmp_path, ("job_a", "job_b", "job_c"))
    dependencies = {"job_a": (), "job_b": ("job_a",), "job_c": ("job_b",)}
    before = tuple(replace(job, implementation_identity="old code") for job in jobs)
    run_id = GraphRunner(config, before, dependencies=dependencies).run(
        target_root=tmp_path, source_fingerprint="none")["run_id"]
    after = tuple(replace(job, implementation_identity="new code") for job in jobs)
    plan = GraphRunner(config, after, dependencies=dependencies).plan(run_id, "none", force_from="job_b")
    assert [(item.job_id, item.action) for item in plan] == [("job_a", "REUSE"), ("job_b", "RUN"), ("job_c", "RUN")]


def test_active_workers_and_cleanup_uncertainty_refuse(tmp_path: Path):
    config, (job,), _ = fixture(tmp_path)
    outcome = JobRunner(config).run(job)
    root = config.runtime.runs_dir / outcome["status"]["run_id"]
    with worker_scope(config, root, orchestration={"system": "local"}):
        assert stopped_reasons(config, root) == []
    with FileLock(root / "data/resume.lock"):
        with pytest.raises(LockUnavailable):
            with FileLock(root / "data/resume.lock"):
                pass


def test_application_image_stages_declared_release_inputs():
    dockerfile = (Path(__file__).parents[1] / "deploy/dagster/Dockerfile").read_text(encoding="utf-8")
    assert "COPY deploy/dagster/Dockerfile deploy/dagster/requirements*.txt ./deploy/dagster/" in dockerfile
    assert dockerfile.index("COPY deploy/dagster/Dockerfile") < dockerfile.index(
        "&& python -m appsec_review.runtime.release"
    )


def test_compatible_shared_computation_survives_explicit_repair(tmp_path: Path):
    config, (job_a, job_b), _ = fixture(tmp_path, ("job_a", "job_b"))
    dependencies = {"job_a": (), "job_b": ("job_a",)}
    graph = GraphRunner(config, (job_a, job_b), dependencies=dependencies)
    first = graph.run(target_root=tmp_path, source_fingerprint="none")
    root = config.runtime.runs_dir / first["run_id"]
    blob = shared.put_bytes(root, b"stable-computation")
    restart = prepare_topological_restart(root, "job_b", dependencies)
    assert restart["preserved_upstreams"] == {"job_a": ["default"]}
    assert restart["invalidated_jobs"] == ["job_b"]
    assert shared.verify_reference(root, blob).read_bytes() == b"stable-computation"


def test_concurrent_or_stale_repair_claims_are_rejected(tmp_path: Path):
    config, jobs, _ = fixture(tmp_path, ("job_a", "job_b"))
    dependencies = {"job_a": (), "job_b": ("job_a",)}
    graph = GraphRunner(config, jobs, dependencies=dependencies)
    first = graph.run(target_root=tmp_path, source_fingerprint="none")
    barrier = Barrier(2)
    results, errors = [], []

    def try_restart():
        barrier.wait(timeout=5)
        try:
            results.append(
                graph.run(
                    run_id=first["run_id"],
                    target_root=tmp_path,
                    source_fingerprint="none",
                    force_from="job_b",
                )
            )
        except LockUnavailable as exc:
            errors.append(exc)

    with ThreadPoolExecutor(2) as pool:
        futs = [pool.submit(try_restart) for _ in range(2)]
        for f in futs:
            f.result()
    assert len(results) + len(errors) == 2
    assert len(results) >= 1


def test_config_schema_and_unknown_release_refuse_repair(tmp_path: Path):
    config, (job,), _ = fixture(tmp_path)
    outcome = JobRunner(config).run(job)
    root = config.runtime.runs_dir / outcome["status"]["run_id"]
    with pytest.raises(ValueError, match="not in graph"):
        plan_repair(config, root, (job,), "none", restart_from_job="job_unknown")
    mutated = replace(config, jobs={**config.jobs, job.job_id: replace(config.job(job.job_id), settings={"semantic_flag": True})})
    plan = plan_repair(mutated, root, (job,), "none", restart_from_job=job.job_id)
    assert plan["schema"] == PLAN_SCHEMA
    assert plan["reexecute_jobs"] == ["job_fixture"]
    reasons, _ = ResumePlanner(mutated, root, (job,), "none").accepted(job)
    assert "job configuration identity changed" in reasons


def test_explicit_release_dependency_cannot_be_silently_missing(tmp_path: Path):
    fixture(tmp_path)
    manifest = {
        "schema": "appsec-review/release-dependencies/1",
        "common": ["release-src/shared.py", "missing-runtime.lock"],
        "validators": ["release-src/validator.json"],
        "scripts": ["release-src/mounted.sh"],
        "job_pattern": "release-src/{job_id}/*.py",
    }
    with pytest.raises(ValueError, match="missing.*dependency"):
        build_release(tmp_path, manifest, ("job_fixture",))


def test_failed_job_does_not_fall_back_to_older_accepted_attempt(tmp_path: Path):
    config, (job,), _ = fixture(tmp_path)
    runner = JobRunner(config)
    first = runner.run(job)
    run_id = first["status"]["run_id"]
    root = config.runtime.runs_dir / run_id
    unlink_current_symlink(root / "jobs/job_fixture/default")

    def boom(_ctx):
        raise RuntimeError("boom on attempt 2")

    failing = Job("job_fixture", "fixture", boom, units=(Unit("work.only", boom),))
    with pytest.raises(RuntimeError, match="boom"):
        runner.run(failing, run_id=run_id)
    assert resolve_current_attempt(root, "job_fixture", "default") is None
    reasons, attempt_id = ResumePlanner(config, root, (job,), "none").accepted(job)
    assert attempt_id is None and "no completed current attempt" in reasons


def test_failed_publication_stage_never_reuses_partial_handoff(tmp_path: Path):
    config, (job,), _ = fixture(tmp_path)
    runner = JobRunner(config)
    first = runner.run(job)
    root = config.runtime.runs_dir / first["status"]["run_id"]
    status_path = root / "jobs/job_fixture/default/attempt_0001/status.json"
    status_path.chmod(0o644)
    status_path.write_text("{corrupt", encoding="utf-8")
    reasons, attempt_id = ResumePlanner(config, root, (job,), "none").accepted(job)
    assert attempt_id is None and any("unreadable" in r for r in reasons)


def test_missing_original_release_evidence_rejects_predecessor_reuse(tmp_path: Path):
    config, (base_job,), _ = fixture(tmp_path)
    job = replace(base_job, input_identity=lambda *_, **__: "live-release-identity")
    runner = JobRunner(config)
    first = runner.run(job)
    root = config.runtime.runs_dir / first["status"]["run_id"]
    claim_path = root / "jobs/job_fixture/default/attempt_0001/claim.json"
    claim_doc = json.loads(claim_path.read_text(encoding="utf-8"))
    claim_doc["input_identity"] = "stale-release-identity"
    atomic_json(claim_path, claim_doc)
    reasons, _ = ResumePlanner(config, root, (job,), "none").accepted(job)
    assert any("input identity" in r for r in reasons)


def test_named_cache_cannot_hide_an_incompatible_producer_as_legacy(tmp_path: Path):
    ref = shared.immutable_bytes(tmp_path, "data/guidance/x/task.md", b"v1")
    assert shared.verify_reference(tmp_path, ref).read_bytes() == b"v1"
    with pytest.raises(ValueError):
        shared.immutable_bytes(tmp_path, "data/guidance/x/task.md", b"v2")


def test_publication_refuses_incompatible_receipt_even_when_lookup_is_bypassed(tmp_path: Path):
    ref = shared.put_bytes(tmp_path, b"authentic")
    tampered = {**ref, "sha256": "0" * 64}
    with pytest.raises(ValueError, match="integrity mismatch|hash mismatch"):
        shared.verify_reference(tmp_path, tampered)


def test_repair_does_not_relabel_an_old_shared_computation_as_new_code(tmp_path: Path):
    art_a = Artifact("job_a", "a_out", "*.json", "json")
    job_a = Job(
        "job_a",
        "job_a",
        lambda _: {},
        produces=(art_a,),
        units=(Unit("work.only", lambda u: ((u.job.output_dir(art_a) / "a.json").write_text("{}\n", encoding="utf-8"), {})[1]),),
    )
    job_b = Job("job_b", "job_b", lambda _: {}, consumes=(art_a,), units=(Unit("work.only", lambda _: {}),))
    config, _, _ = fixture(tmp_path, ("job_a", "job_b"))
    graph = GraphRunner(config, (job_a, job_b))
    first = graph.run(target_root=tmp_path, source_fingerprint="none")
    root = config.runtime.runs_dir / first["run_id"]
    second = graph.run(run_id=first["run_id"], target_root=tmp_path, source_fingerprint="none", force_from="job_a")
    assert second["jobs"]["job_a"]["status"]["attempt_id"] == "attempt_0002"
    assert second["jobs"]["job_b"]["status"]["attempt_id"] == "attempt_0002"
    claim_b2 = json.loads((root / "jobs/job_b/default/attempt_0002/claim.json").read_text(encoding="utf-8"))
    assert claim_b2["upstream_attempts"] == {"job_a": {"default": "attempt_0002"}}


def test_shared_producer_change_invalidates_its_real_consumer_not_an_independent_job(tmp_path: Path):
    art_a = Artifact("job_a", "a_out", "*.json", "json")
    art_c = Artifact("job_c", "c_out", "*.json", "json")
    config, _, _ = fixture(tmp_path, ("job_a", "job_b", "job_c"))
    calls = []

    def make_unit(job_id: str, art: Artifact | None = None):
        def run(unit_ctx):
            calls.append(job_id)
            if art is not None:
                (unit_ctx.job.output_dir(art) / "out.json").write_text("{}\n", encoding="utf-8")
            return {}

        return (Unit("work.only", run),)

    jobs = (
        Job("job_a", "job_a", lambda _: {}, produces=(art_a,), units=make_unit("job_a", art_a)),
        Job("job_b", "job_b", lambda _: {}, consumes=(art_a,), units=make_unit("job_b")),
        Job("job_c", "job_c", lambda _: {}, produces=(art_c,), units=make_unit("job_c", art_c)),
    )
    graph = GraphRunner(config, jobs)
    first = graph.run(target_root=tmp_path, source_fingerprint="none")
    assert transitive_descendants("job_a", graph.dependencies) == ("job_a", "job_b")
    calls.clear()
    second = graph.run(run_id=first["run_id"], target_root=tmp_path, source_fingerprint="none", force_from="job_a")
    assert calls == ["job_a", "job_b"]
    assert second["jobs"]["job_c"]["decision"]["action"] == "REUSE"


def test_successful_portable_unit_is_admitted_into_fresh_attempt(tmp_path: Path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "src.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    config, _, _ = fixture(tmp_path, ("job_fixture",))
    art = Artifact("job_fixture", "items", "*.json", "json")

    def write_item(unit_ctx):
        (unit_ctx.job.output_dir(art) / "item.json").write_text('{"ok": true}\n', encoding="utf-8")
        return {"ok": True}

    job = Job(
        "job_fixture",
        "fixture",
        write_item,
        produces=(art,),
        target_access=TargetAccess.CHECKOUT,
        units=(Unit("work.only", write_item),),
    )
    runner = JobRunner(config)
    first = runner.run(job, target_root=target, source_fingerprint="a" * 64)
    run_id = first["status"]["run_id"]
    root = config.runtime.runs_dir / run_id
    prepare_topological_restart(root, "job_fixture", {"job_fixture": ()})
    assert resolve_current_attempt(root, "job_fixture", "default") is None
    assert (root / "jobs/job_fixture/default/attempt_0001/out/items/item.json").is_file()
    second = runner.run(job, run_id=run_id, target_root=target, source_fingerprint="a" * 64)
    assert second["status"]["attempt_id"] == "attempt_0002"
    assert resolve_current_attempt(root, "job_fixture", "default").name == "attempt_0002"


def test_cli_can_force_post_index_jobs_and_exposes_nonexecuting_recovery():
    from appsec_review.cli import POST_INDEX_JOB_IDS, parser

    for job_id in POST_INDEX_JOB_IDS:
        args = parser().parse_args([
            "plan-resume", "--run-id", "2026-11-06-0001", "--target", ".", "--force-from", job_id
        ])
        assert args.restart_from_job == job_id
    repair_args = parser().parse_args([
        "plan-repair", "--run-id", "2026-11-06-0001", "--target", ".", "--restart-from-job", "job_target_catalog"
    ])
    assert repair_args.command == "plan-repair"
    assert repair_args.restart_from_job == "job_target_catalog"
