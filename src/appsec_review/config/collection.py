"""Closed selection for offline collection on an already available checkout."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .loader import JobConfig


COLLECTION_GRAPH = "wave1_collection"
PUBLICATION_JOB = "job_review_data_indexing"
REQUIRED = frozenset({
    "job_model_connectivity", "job_image_pin_verification", "job_target_acquisition",
    "job_review_intake", "job_target_catalog", "job_target_analysis_plan", PUBLICATION_JOB,
})
COLLECTORS = REQUIRED | {
    "job_source_history_analysis", "job_change_context_analysis", "job_build_environment_analysis",
    "job_ci_configuration_analysis", "job_tree_sitter_ast", "job_evidence_collection",
    "job_binary_evidence_indexing",
}


def select_collection(jobs: dict[str, JobConfig]) -> None:
    enabled = {name for name, job in jobs.items() if job.settings.get("enabled", True)}
    if missing := REQUIRED - enabled:
        raise ValueError(f"collection requires enabled jobs: {sorted(missing)}")
    for name, job in jobs.items():
        settings = dict(job.settings)
        if name not in COLLECTORS:
            settings["enabled"] = False
        elif job.development is not None:
            raise ValueError(f"collection refuses development input overrides: {name}")
        elif name == "job_source_history_analysis":
            settings["github"] = {**settings["github"], "enabled": False}
        elif name == "job_target_analysis_plan":
            settings["model"] = {**settings["model"], "enabled": False}
        jobs[name] = replace(job, settings=MappingProxyType(settings))


def check_collection_binding(root: Path, collection_only: bool, config_sha: str) -> None:
    manifest = root / "data/configuration/manifest.json"
    if manifest.exists():
        frozen = json.loads(manifest.read_bytes())
        mode = frozen.get("selection", {}).get("collection_only", False)
        if mode is not collection_only or (mode and frozen["resolved_sha256"] != config_sha):
            raise ValueError("collection mode and its configuration cannot change within a run")
