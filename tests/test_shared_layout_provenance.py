"""Immutable named-file helpers, publication scope propagation, and concurrent cell execution."""
from __future__ import annotations

import ast
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier, Lock
from types import SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.retrieval.index import IndexBuilder
from appsec_review.review.cells import reuse_or_run, run_cell
from appsec_review.runtime import Job, JobRunner, Unit
from appsec_review.runtime.artifacts import Artifact
from appsec_review.storage import file_sha256
from appsec_review.storage import shared
from tests.review.test_cells import FakeCore, ScriptedInfer, capability, final, spec, validate
from tests.test_job_runtime import write_config
from tests.test_shared_artifacts import actor

LAYOUTS = {
    "index-shard": "data/indices/source/a.sqlite",
    "owasp-shard": "data/indexes/owasp/applicability/a.json",
    "guidance": "data/guidance/a/task.md",
    "review-package": "data/review-packages/a/manifest.json",
    "review-cell": "data/jobs/job_inference_security_review/cells/a/attempt-1.json",
    "cell-check": "data/jobs/job_inference_security_review/cells/a/judge-request-check-1.json",
}


def context(owner: shared.SharedArtifacts):
    return SimpleNamespace(
        run_root=owner.run_root,
        attempt_root=owner.attempt_root,
        run_id=owner.actor["run_id"],
        attempt_id=owner.actor["attempt_id"],
        orchestration=owner.actor["orchestration"],
        config=SimpleNamespace(job_id=owner.actor["job_id"]),
    )


def provenance_scope(owner: shared.SharedArtifacts):
    """Bind shared-artifact active-attempt scope for compatibility callers."""
    return shared.publication_scope_for_owner(shared.SharedArtifacts.for_job(context(owner)))


def receipts(owner: shared.SharedArtifacts, namespace: str) -> list[dict]:
    del owner, namespace
    return []


@pytest.mark.parametrize("namespace", LAYOUTS)
def test_named_layout_publishes_immutable_bytes_and_verifies_consumption(tmp_path: Path, namespace: str):
    path = tmp_path / LAYOUTS[namespace]
    one, two = actor(tmp_path, 1), actor(tmp_path, 2)
    with provenance_scope(one):
        ref = shared.publish_named(tmp_path, path, b"same bytes", namespace=namespace, computation={"request": "a"})
    assert path.read_bytes() == b"same bytes"
    with provenance_scope(two):
        shared.consume_named(tmp_path, path, namespace=namespace, expected_sha256=ref["sha256"])
    assert shared.verify_reference(tmp_path, ref).read_bytes() == b"same bytes"
    with pytest.raises(ValueError, match="integrity mismatch|hash mismatch"):
        shared.consume_named(tmp_path, path, namespace=namespace, expected_sha256="0" * 64)


def test_cell_reporting_is_readonly_offline(tmp_path: Path):
    from appsec_review.reporting.sources import RunReader

    one = actor(tmp_path, 1)
    path = tmp_path / LAYOUTS["review-cell"]
    with provenance_scope(one):
        shared.publish_named(tmp_path, path, b'{"cell_id":"a"}\n', namespace="review-cell")
    run_reader = RunReader(tmp_path)
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert run_reader.read_cell_receipt(path) == {"cell_id": "a"}
    assert before == {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}


def test_build_guidance_identity_includes_model_without_overwriting_old_bundle(tmp_path: Path):
    from appsec_review.jobs.job_project_build.job import _repair_guidance

    one, two = actor(tmp_path, 1), actor(tmp_path, 2)
    unit = SimpleNamespace(job=SimpleNamespace(repository_root=Path(__file__).parents[1], run_root=tmp_path))
    with provenance_scope(one):
        first = _repair_guidance(unit, "native", {"provider": "fixture", "model": "one", "reasoning": "low"})
    original = {p: p.read_bytes() for p in (tmp_path / "data/guidance" / first[-1]).iterdir()}
    with provenance_scope(two):
        second = _repair_guidance(unit, "native", {"provider": "fixture", "model": "two", "reasoning": "low"})
    assert first[-1] != second[-1]
    assert all(p.read_bytes() == raw for p, raw in original.items())


def test_failed_guidance_publication_is_not_cached_as_ready_for_inference(tmp_path: Path, monkeypatch):
    from appsec_review.jobs.job_inference_security_review import teams
    from appsec_review.review.models import Lane, Role

    ctx = SimpleNamespace(
        _lock=Lock(),
        _bundles={},
        _pinned=set(),
        repository_root=tmp_path,
        run_root=tmp_path,
        vocabulary=None,
        crosswalk=None,
    )
    monkeypatch.setattr(teams, "compose_bundle", lambda *args, **kwargs: {"sha256": "a" * 64})
    monkeypatch.setattr(teams, "attach_querying_skill_to_bundle", lambda root, bundle, **kwargs: bundle)
    monkeypatch.setattr(teams, "render_prompt", lambda bundle: "fixture prompt")
    attempts = []

    def pin(*_args):
        attempts.append(1)
        if len(attempts) == 1:
            raise OSError("interrupted guidance publication")

    monkeypatch.setattr(teams, "pin_bundle", pin)
    arguments = dict(
        role=Role.HYPOTHESIS_HUNTER,
        persona="fixture",
        stack="fixture",
        task="fixture",
        lane=Lane.HUNT,
        capability=capability(),
    )
    with pytest.raises(OSError, match="interrupted"):
        teams.ReviewContext.bundle(ctx, **arguments)
    assert not ctx._pinned
    assert teams.ReviewContext.bundle(ctx, **arguments)["text"] == "fixture prompt"
    assert len(attempts) == 2 and ctx._pinned == {"a" * 64}


def test_runner_threads_propagate_publication_scope_into_index_builder(tmp_path: Path):
    source_art = Artifact("job_fixture", "source_index", "*.sqlite", "sqlite")
    runner = JobRunner(load_config(write_config(tmp_path)))

    def handler(unit):
        def build():
            assert shared.current() is not None
            path = unit.job.output_dir(source_art) / "a.sqlite"
            builder = IndexBuilder(path, name="source", fingerprint="a" * 64, target_snapshot="b" * 64)
            builder.build()
            return file_sha256(path)

        with shared.PublicationThreadPoolExecutor(2) as pool:
            assert pool.submit(build).result()
        return {}

    job = Job("job_fixture", "fixture", handler, produces=(source_art,), units=(Unit("work.only", handler),))
    outcome = runner.run(
        job,
        source_fingerprint="b" * 64,
        orchestration={"system": "dagster", "run_id": "thread-producer"},
    )
    assert outcome["status"]["status"] == "SUCCEEDED"
    assert shared.current() is None


def test_cell_concurrency_retains_both_results_and_later_reuse(tmp_path: Path):
    owners = [actor(tmp_path, i) for i in (1, 2)]
    root = tmp_path / "data/jobs/job_inference_security_review/cells"
    barrier = Barrier(2)

    def compute(owner):
        infer = ScriptedInfer(final())

        def invoke(request, **kwargs):
            barrier.wait(timeout=10)
            return infer(request, **kwargs)

        with provenance_scope(owner):
            return run_cell(
                spec(),
                infer=invoke,
                core=FakeCore(),
                capability=capability(),
                receipts_root=root,
                validate_final=validate,
            )

    with ThreadPoolExecutor(2) as pool:
        outcomes = list(pool.map(compute, owners))
    assert all(outcome.receipt_paths[0].is_file() for outcome in outcomes)
    consumer = actor(tmp_path, 3)
    infer = ScriptedInfer()
    with provenance_scope(consumer):
        reused = reuse_or_run(
            spec(),
            infer=infer,
            core=FakeCore(),
            capability=capability(),
            receipts_root=root,
            validate_final=validate,
        )
    assert reused.reused and not infer.requests


def test_runtime_executors_cannot_drop_publication_scope():
    root = Path(__file__).resolve().parents[1] / "src" / "appsec_review"
    allowed = {
        "storage/shared.py", "orchestration/dagster/native_operator.py", "jobs/job_debug_symbol_indexing/job.py",
        "runtime/graph.py",  # starts whole jobs, each in a copy of the caller's context
        "owasp_workbench/engine.py",  # a type annotation; the pools it holds are publication pools
        "start_refusal.py",  # the base class of the publication pool
        "library_reachability/fix_commit_refresh.py",  # a maintainer's refresh tool, outside a run
        "storage/validation_snapshot.py",  # only probes and hashes files, publishes nothing
        "lean/extract/harness/native_driver.py",  # runs inside the tool container, without this package
    }
    violations = []
    for path in sorted(root.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "ThreadPoolExecutor" not in text:
            continue
        for node in ast.walk(ast.parse(text)):
            raw_import = (
                isinstance(node, ast.ImportFrom)
                and node.module == "concurrent.futures"
                and any(alias.name == "ThreadPoolExecutor" for alias in node.names)
            )
            raw_attribute = isinstance(node, ast.Attribute) and node.attr == "ThreadPoolExecutor"
            if (raw_import or raw_attribute) and path.relative_to(root).as_posix() not in allowed:
                violations.append(f"{path.relative_to(root).as_posix()}:{node.lineno}")
    assert not violations, "use PublicationThreadPoolExecutor: " + ", ".join(violations)
