"""Run the job on a prepared C++ project, with the compiler and Lean supplied by the caller."""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.artifacts import (
    ANALYSIS_PLAN_DOCUMENTS,
    HISTORY_DOCUMENTS,
    LEAN_COMPONENT_CONTRACT,
    LEAN_MODEL_GENERATION_TOOL_IO,
    LEAN_MODEL_MANIFEST,
    LEAN_MODEL_ROUND_ITEMS,
    LEAN_SNAPSHOT_INVENTORY,
)
from appsec_review.jobs.cpp_index_scopes import IndexScope
from appsec_review.jobs.job_lean_model_generation import JOB_ID, build_job
from appsec_review.jobs.job_lean_model_generation import job as job_module
from appsec_review.lean.determination.bundle import RoundBundle, complete_bundle, save_bundle
from appsec_review.lean.determination.claims import ClaimSet, ClaimSource
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.inventory import SnapshotInventory
from appsec_review.lean.determination.model import ModelManifest
from appsec_review.lean.determination.rounds import MaintenanceRound, RoundItem, count_items, total_cost
from appsec_review.lean.determination.vocabulary import ClaimSourceKind
from appsec_review.observability.findings.target_identity import ResolvedTargetIdentity
from appsec_review.runtime import JobRunner
from appsec_review.runtime.artifacts import INSTANCE_STATUS_SCHEMA, Artifact, current_link_path
from tests.capture_fakes import build_capture_toml

CONFIG = """
[runtime]
runs_dir = "runs"
data_dir = "data"
[jobs.{job}]
name = "lean_model_generation"
[jobs.{job}.settings]
enabled = true
{settings}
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

    def component(self, contract_id: str) -> Mapping[str, Any]:
        return next(row for row in self.result["components"] if row["contract_id"] == contract_id)

    def items(self, contract_id: str) -> list[dict[str, Any]]:
        return self.read(LEAN_MODEL_ROUND_ITEMS.name, f"{contract_id}/model-round-items.json")["items"]

    def dispositions(self, contract_id: str, kind: str = "model") -> dict[str, str]:
        return {row["subject"]: row["disposition"] for row in self.items(contract_id) if row["kind"] == kind}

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


def publish(run_root: Path, artifact: Artifact, name: str, document: Mapping[str, Any]) -> None:
    """Publish one document as the job that produces it does."""
    attempt = run_root / "jobs" / artifact.job / "default" / "attempt_0001"
    folder = attempt / "out" / artifact.name
    folder.mkdir(parents=True)
    (folder / name).write_text(json.dumps(document), encoding="utf-8")
    (attempt / "status.json").write_text(json.dumps({
        "schema": INSTANCE_STATUS_SCHEMA, "job_id": artifact.job, "instance": "default", "attempt": 1,
        "terminal_status": "SUCCEEDED"}), encoding="utf-8")
    (attempt.parent / "current").symlink_to(attempt.name)


def publish_binding(run_root: Path, commit: str, repository: str) -> None:
    """Publish which commit the target is, as the source-history job does."""
    publish(run_root, HISTORY_DOCUMENTS, "resolve_sources-bind_snapshot-binding.json", {
        "schema": "appsec-review/source-history-binding/1", "run_id": run_root.name, "binding": "exact",
        "snapshot_commit": commit,
        "source": {"source_id": ".", "root": ".", "source_count": 1, "github_repository": repository},
    })


def run_job(folder: Path, monkeypatch: pytest.MonkeyPatch, identity: ResolvedTargetIdentity | tuple[str, str],
            contracts: Mapping[str, Any], scopes: Callable[[Path], tuple[Any, Sequence[IndexScope], Mapping[str, str]]],
            native: Any, lean: Any, settings: str = "", topology: Mapping[str, Any] | None = None) -> Outcome:
    """Run the job once in ``folder``, with extra TOML ``settings``, and return what it published.

    ``topology`` is what the analysis plan says about the projects of the target. With a commit and a repository as ``identity``, the source history of the run records them and the job
    finds them itself.
    """
    if isinstance(identity, ResolvedTargetIdentity):
        monkeypatch.setattr(job_module, "resolve_target_identity", lambda *_args, **_kwargs: identity)
    components = folder / "data" / "lean" / "components"
    components.mkdir(parents=True, exist_ok=True)
    for old in components.iterdir():
        old.unlink()
    for name, contract in contracts.items():
        text = contract if isinstance(contract, str) else json.dumps(contract)
        (components / f"{name}.json").write_text(text, encoding="utf-8")
    config = folder / "appsec-review.toml"
    config.write_text(CONFIG.format(job=JOB_ID, settings=settings) + build_capture_toml(), encoding="utf-8")
    cfg = load_config(config)
    runner = JobRunner(cfg)
    run_id, run_root = runner.runs.create(datetime.now(timezone.utc))
    publish(run_root, ANALYSIS_PLAN_DOCUMENTS, "accepted-analysis-plan.json", {"build_topology": topology or {}})
    if not isinstance(identity, ResolvedTargetIdentity):
        publish_binding(run_root, *identity)
    outcome = runner.run(build_job(native_factory=native, lean_factory=lean, scope_loader=scopes), run_id=run_id)
    out = current_link_path(cfg.runtime.runs_dir / outcome["run_id"], JOB_ID) / "out"
    return Outcome(json.loads((out / LEAN_MODEL_GENERATION_TOOL_IO.name / "summary.json").read_text("utf-8")), out)


def save_round(published: Outcome, contract_id: str, folder: Path) -> str:
    """Save what the job published as a finished round without claims, and return the setting that uses it."""
    profile = published.component(contract_id)["build_profile"]
    contract = ComponentContract.from_mapping(
        published.read(LEAN_COMPONENT_CONTRACT.name, f"{contract_id}/component-contract.json"))
    manifest = ModelManifest.from_mapping(
        published.read(LEAN_MODEL_MANIFEST.name, f"{contract_id}/model-manifest.json"))
    inventory = SnapshotInventory.from_mapping(
        published.read(LEAN_SNAPSHOT_INVENTORY.name, f"{profile}/snapshot-inventory.json"))
    items = tuple(RoundItem.from_mapping(row, "item") for row in published.items(contract_id))
    target = contract.snapshot.target
    claims = ClaimSet("claims", target, (ClaimSource("none", ClaimSourceKind.VULNERABILITY_LIST, "0" * 64, 0),), (), ())
    record = MaintenanceRound(
        "round-one", target, None, contract.snapshot, contract.ref, None, inventory.ref, None, claims.ref, 0, (),
        items, count_items(items), total_cost(items))
    saved = folder / "rounds" / contract_id
    saved.mkdir(parents=True)
    ref = save_bundle(saved, complete_bundle(
        RoundBundle(record, contract, inventory, manifest, claims, (), (), ()), None))
    return (f'previous_rounds = [{{ contract_id = "{contract_id}", path = "rounds/{contract_id}", '
            f'sha256 = "{ref.sha256}" }}]')
