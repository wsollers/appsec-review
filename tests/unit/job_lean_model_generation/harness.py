"""Run the job on a prepared C++ project, with the compiler and Lean supplied by the caller."""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.cpp_index_scopes import IndexScope
from appsec_review.jobs.job_lean_model_generation import JOB_ID, build_job
from appsec_review.jobs.job_lean_model_generation import job as job_module
from appsec_review.observability.findings.target_identity import ResolvedTargetIdentity
from appsec_review.runtime import JobRunner
from appsec_review.runtime.artifacts import current_link_path
from tests.capture_fakes import build_capture_toml

CONFIG = """
[runtime]
runs_dir = "runs"
data_dir = "data"
[jobs.{job}]
name = "lean_model_generation"
[jobs.{job}.settings]
enabled = true
previous_rounds = [{previous}]
[jobs.{job}.steps.generate]
workers = 1
[jobs.{job}.steps.generate.tasks.component_models]
"""


@dataclass(frozen=True)
class Outcome:
    result: Mapping[str, Any]
    out: Path

    def read(self, artifact: str, name: str) -> Any:
        return json.loads((self.out / artifact / name).read_text(encoding="utf-8"))

    def has(self, artifact: str) -> bool:
        return (self.out / artifact).is_dir() and any((self.out / artifact).rglob("*.*"))

    @property
    def messages(self) -> str:
        return "\n".join(str(gap["reason"]) for gap in self.result["gaps"])


def scope_of(case_root: Path, commands: Sequence[Mapping[str, Any]], root: str = ".", name: str = "main") -> IndexScope:
    """The accepted project whose files are in ``case_root``."""
    source, prefix = case_root / "source", "" if root == "." else f"{root}/"
    files = tuple({"target_path": prefix + path.relative_to(source).as_posix(),
                   "scratch_path": path.relative_to(case_root).as_posix(),
                   "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
                  for path in sorted(source.rglob("*")) if path.is_file())
    return IndexScope(f"cpp-scope-{name}", name, name, root, "a" * 64, case_root, files, tuple(commands), {})


def identity_of(target: str, commit: str | None, content: str | None) -> ResolvedTargetIdentity:
    return ResolvedTargetIdentity(target_id=target, repository=None, source_revision=commit or "unknown",
                                  snapshot_commit=commit, source_fingerprint=content, resolution_source="test")


def run_job(folder: Path, monkeypatch: pytest.MonkeyPatch, identity: ResolvedTargetIdentity,
            contracts: Mapping[str, Any], scopes: Callable[[Path], tuple[Any, Sequence[IndexScope], Mapping[str, str]]],
            native: Any, lean: Any, previous: Sequence[Mapping[str, str]] = ()) -> Outcome:
    """Run the job once in ``folder`` and return its result and published files."""
    monkeypatch.setattr(job_module, "resolve_target_identity", lambda *_args, **_kwargs: identity)
    components = folder / "data" / "lean" / "components"
    components.mkdir(parents=True, exist_ok=True)
    for old in components.iterdir():
        old.unlink()
    for name, contract in contracts.items():
        text = contract if isinstance(contract, str) else json.dumps(contract)
        (components / f"{name}.json").write_text(text, encoding="utf-8")
    rows = ", ".join("{ " + ", ".join(f'{key} = "{value}"' for key, value in row.items()) + " }" for row in previous)
    config = folder / "appsec-review.toml"
    config.write_text(CONFIG.format(job=JOB_ID, previous=rows) + build_capture_toml(), encoding="utf-8")
    cfg = load_config(config)
    outcome = JobRunner(cfg).run(build_job(native_factory=native, lean_factory=lean, scope_loader=scopes))
    current = current_link_path(cfg.runtime.runs_dir / outcome["run_id"], JOB_ID)
    unit = next(iter(outcome["result"]["outputs"].values())) if "outputs" in outcome.get("result", {}) else None
    out = current / "out"
    result = unit or json.loads((out / "lean_model_generation_tool_io" / "summary.json").read_text(encoding="utf-8"))
    return Outcome(result, out)
