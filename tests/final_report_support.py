"""Shared support for the final publication gate and final report tests.

``run_review_chain`` drives the real inference review with its scripted ``Infer`` double (no model),
then the gate, then the report, each through the application runner exactly as a graph run does. The
repository configuration's own ``[jobs.job_final_*]`` tables are used unchanged. Each chain carries the
environment it was built with, so several chains can live in one test module without interfering.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
import gc
import hashlib
import json
import os
from pathlib import Path
import shutil
from typing import TYPE_CHECKING, Any, Iterator, Mapping

from appsec_review.config import load_config
from appsec_review.jobs.accepted_review import accepted_handoff_binding
from appsec_review.runtime.artifacts import (
    resolve_current_attempt,
    seal_tree,
    unit_step_dir,
    unseal_tree,
)
from appsec_review.runtime.runner import JobRunner
from appsec_review.storage import canonical_json

if TYPE_CHECKING:
    from tests.fixtures.inference_review.builder import FixtureRun

ROOT = Path(__file__).resolve().parents[1]
JOB = "job_inference_security_review"

GATE = "job_final_publication_gate"
REPORT = "job_final_report_publication"


def job_tables(job_id: str) -> str:
    """The repository configuration's tables for one job, verbatim."""
    text = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    start = text.index(f"[jobs.{job_id}]\n")
    lines: list[str] = []
    for line in text[start:].splitlines():
        if line.startswith("[") and job_id not in line:
            break
        lines.append(line)
    return "\n".join(lines) + "\n"


def write_chain_config(base: Path, runs_dir: Path) -> Path:
    from tests.fixtures.inference_review.acceptance import write_config
    return write_config(base, runs_dir, extra=job_tables(GATE) + job_tables(REPORT))


@contextmanager
def environment(values: Mapping[str, str]) -> Iterator[None]:
    saved = {key: os.environ.get(key) for key in values}
    os.environ.update(values)
    try:
        yield
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def run_job(config: Path, job: Any, run_id: str, upstream: Mapping[str, str] | None = None,
            env: Mapping[str, str] | None = None) -> Mapping[str, Any]:
    with environment(env or {}):
        runner = JobRunner(load_config(config))
        claim = runner.begin_attempt(job, run_id=run_id, upstream_handoffs=dict(upstream or {}))
        for unit in job.units:
            runner.execute_or_reuse_unit(job, claim, unit.unit_id)
        outcome = dict(runner.finalize_attempt(job, claim))
        if "handoff" not in outcome:
            bound = accepted_handoff_binding(runner.runs.resolve(str(outcome.get("run_id") or claim["run_id"])), job.job_id)
            if bound is not None:
                outcome["handoff"] = dict(bound[0].handoff)
        return outcome


def gate_job():
    from appsec_review.jobs.job_final_publication_gate import build_job
    return build_job(repository_root=ROOT)


def report_job():
    from appsec_review.jobs.job_final_report_publication import build_job
    return build_job(repository_root=ROOT)


def review_job():
    from tests.fixtures.inference_review.acceptance import build_registry
    return build_registry().build(JOB)


@dataclass
class Chain:
    base: Path
    fixture: FixtureRun
    config: Path
    env: Mapping[str, str]
    snapshot: Path | None = None
    review: Mapping[str, Any] = field(default_factory=dict)

    @property
    def run_root(self) -> Path:
        return self.fixture.run_root

    def unit_file(self, job_id: str, unit: str, name: str) -> Path:
        cur = resolve_current_attempt(self.run_root, job_id, "default")
        if cur is not None:
            return unit_step_dir(cur, unit) / name
        attempts = self.run_root / "data" / "jobs" / job_id / "attempts"
        step, task = unit.split(".")
        return sorted(attempts.iterdir())[-1] / "steps" / step / "tasks" / task / name

    def read(self, job_id: str, unit: str, name: str) -> Any:
        return json.loads(self.unit_file(job_id, unit, name).read_text(encoding="utf-8"))

    def handoff(self, job_id: str) -> dict[str, Any]:
        bound = accepted_handoff_binding(self.run_root, job_id)
        if bound is None:
            raise FileNotFoundError(f"no accepted handoff for {job_id}")
        return dict(bound[0].handoff)

    def pointer_sha(self, job_id: str) -> str:
        bound = accepted_handoff_binding(self.run_root, job_id)
        if bound is None:
            raise FileNotFoundError(f"no accepted handoff for {job_id}")
        return bound[1]["sha256"]

    def upstream(self, job_id: str) -> dict[str, str]:
        """The upstream binding a graph run would pass; empty when the upstream has no accepted handoff."""
        bound = accepted_handoff_binding(self.run_root, job_id)
        return {job_id: bound[1]["sha256"]} if bound is not None else {}

    def run_gate(self) -> Mapping[str, Any]:
        return run_job(self.config, gate_job(), self.fixture.run_id, self.upstream(JOB), self.env)

    def run_report(self) -> Mapping[str, Any]:
        return run_job(self.config, report_job(), self.fixture.run_id, self.upstream(GATE), self.env)

    def restore(self) -> None:
        """Put the run tree back exactly as it was when the chain finished (after a tamper test)."""
        assert self.snapshot is not None
        gc.collect()
        if self.base.exists():
            unseal_tree(self.base)
            shutil.rmtree(self.base)
        shutil.copytree(self.snapshot, self.base, symlinks=True)


def run_review_chain(base: Path, logs: Path, *, scenario: Mapping[str, Any] | None = None, teams: int = 1) -> Chain:
    """Inference review (scripted), then the gate and the report, with a snapshot for tamper tests."""
    from tests.fixtures.inference_review.acceptance import write_overlay, write_scenario
    from tests.fixtures.inference_review.builder import build_accepted_index_set

    if base.exists():
        unseal_tree(base)
        shutil.rmtree(base, ignore_errors=True)
    base.mkdir(parents=True)
    logs.mkdir(parents=True, exist_ok=True)
    config = write_chain_config(base, base / "runs")
    overlay = {"APPSEC_REVIEW_CONFIG_OVERLAY": str(write_overlay(base, teams))}
    with environment(overlay):
        fixture = build_accepted_index_set(base, config=config)
    env = {**overlay,
           "APPSEC_C7_CONFIG": str(config),
           "APPSEC_C7_SCENARIO": str(write_scenario(
               logs, fixture.ids, calls=str(logs / "calls.jsonl"), captures=str(logs / "captures"),
               **dict(scenario or {})))}
    chain = Chain(base, fixture, config, env)
    chain.review = run_job(config, review_job(), fixture.run_id, fixture.upstream_handoffs, env=env)
    chain.run_gate()
    chain.run_report()
    chain.snapshot = base.parent / f"{base.name}-snapshot"
    if chain.snapshot.exists():
        unseal_tree(chain.snapshot)
        shutil.rmtree(chain.snapshot, ignore_errors=True)
    shutil.copytree(base, chain.snapshot, symlinks=True)
    return chain


def repin(attempt: Path, changed: Mapping[Path, bytes]) -> None:
    """Re-seal an accepted attempt after rewriting artifacts, so only the injected content differs.

    Admission verifies every digest the handoff, result, outcome and unit records pin, so each JSON
    record in the attempt that carries a replaced digest is rewritten with the new one (and its size),
    until nothing changes.
    """
    digests: dict[str, tuple[str, int]] = {}

    def write(path: Path, payload: bytes) -> None:
        before, after = hashlib.sha256(path.read_bytes()).hexdigest(), hashlib.sha256(payload).hexdigest()
        if before != after:
            digests[before] = (after, len(payload))
            path.write_bytes(payload)

    def update(node: Any) -> bool:
        touched = False
        if isinstance(node, dict):
            for key, value in list(node.items()):
                if isinstance(value, str) and value in digests:
                    node[key] = digests[value][0]
                    if key == "sha256" and "size_bytes" in node:
                        node["size_bytes"] = digests[value][1]
                    touched = True
                else:
                    touched = update(value) or touched
        elif isinstance(node, list):
            for value in node:
                touched = update(value) or touched
        return touched

    unseal_tree(attempt)
    for path in changed:
        if path.exists():
            unseal_tree(path.parent)
    for path, payload in changed.items():
        write(path, payload)
    while True:
        rewritten = False
        for path in sorted(attempt.rglob("*.json")):
            document = json.loads(path.read_bytes())
            if update(document):
                write(path, canonical_json(document))
                rewritten = True
        if not rewritten:
            if (attempt / "out").is_dir():
                seal_tree(attempt / "out")
            return
