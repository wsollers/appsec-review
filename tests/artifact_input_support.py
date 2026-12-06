"""Recorded upstream artifacts published by real fixture jobs into immutable out/ directories."""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.artifacts import (
    ARTIFACT_INDEX_SUMMARY,
    CATALOG_DOCUMENTS,
    LANGUAGE_BUILD_RECEIPTS,
    TARGET_ARTIFACT_INPUTS,
)
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json
from appsec_review.retrieval import write_manifest
from appsec_review.runtime import GraphRunner, Job, TargetAccess, Unit, UnitExecutor
from appsec_review.runtime.registry import builtin_registry
from appsec_review.storage import file_sha256

PRODUCERS = ("job_language_build", "job_artifact_indexing")


def _collect_bound_refs(root: Path, node: Any) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    seen: set[str] = set()

    def walk(item: Any) -> None:
        if isinstance(item, Mapping):
            raw_path = item.get("path")
            raw_sha = item.get("sha256")
            if (
                isinstance(raw_path, str)
                and isinstance(raw_sha, str)
                and not raw_path.startswith("/")
                and "\\" not in raw_path
                and ":" not in raw_path
                and ".." not in raw_path.split("/")
            ):
                candidate = root / raw_path
                if candidate.is_file() and raw_path not in seen:
                    seen.add(raw_path)
                    found.append(artifact_ref(root, candidate))
            for child in item.values():
                walk(child)
        elif isinstance(item, (list, tuple)):
            for child in item:
                walk(child)

    walk(node)
    return found


def _stub_optional_producer(job_id: str) -> Job:
    builtin = builtin_registry().build(job_id)

    def publish(unit):
        for art in builtin.produces:
            unit.job.output_dir(art)
        if job_id == "job_target_catalog":
            unit.job.output_dir(TARGET_ARTIFACT_INPUTS)
            snap = (
                unit.job.source_fingerprint
                if unit.job.source_fingerprint != "none"
                else str(unit.job.evidence_target_snapshot or "a" * 64)
            )
            cat_dir = unit.job.output_dir(CATALOG_DOCUMENTS)
            manifest_path = cat_dir / "index-manifest.json"
            write_manifest(
                manifest_path,
                run_id=unit.job.run_id,
                target_snapshot=snap,
                target_root=unit.job.target_root or unit.job.run_root,
                indexes=[],
            )
            doc_path = unit.job.write_json(
                CATALOG_DOCUMENTS,
                "accepted-catalog.json",
                {
                    "schema": "appsec-review/target-catalog/1",
                    "source_fingerprint": snap,
                    "target_artifacts": [],
                },
            )
            return {
                "schema": "appsec-review/target-catalog/1",
                "artifact": artifact_ref(unit.job.run_root, doc_path),
                "index_manifest": artifact_ref(unit.job.run_root, manifest_path),
                "gaps": [],
                "terminal_status": "SUCCEEDED",
            }
        return {"gaps": [], "terminal_status": "SUCCEEDED"}

    units = (Unit("acceptance.publish_handoff", publish),)
    return Job(
        job_id,
        builtin.name,
        UnitExecutor(units).execute,
        produces=builtin.produces,
        consumes=(),
        target_access=(
            TargetAccess.CHECKOUT
            if builtin.target_access is TargetAccess.CHECKOUT
            else TargetAccess.NONE
        ),
        units=units,
        schema_identity=builtin.schema_identity,
    )


def recorded_job(root, job_id):
    if job_id not in PRODUCERS:
        raise ValueError("not a recorded artifact producer")
    root = Path(root)
    seed = root / "data/inputs/artifact-fixture" / (job_id + ".json")
    source = artifact_ref(root, seed)
    builtin = builtin_registry().build(job_id)
    target_artifact = (
        LANGUAGE_BUILD_RECEIPTS if job_id == "job_language_build" else ARTIFACT_INDEX_SUMMARY
    )
    target_filename = (
        "accepted-language-builds.json"
        if job_id == "job_language_build"
        else "artifact-indexing-summary.json"
    )
    consumes = () if job_id == "job_language_build" else (LANGUAGE_BUILD_RECEIPTS,)

    def publish(unit):
        record = read_bound_json(root, source)
        document = dict(record["document"])
        if job_id == "job_artifact_indexing":
            lang_accepted = accepted_handoff(root, "job_language_build")
            if lang_accepted is None:
                raise FileNotFoundError("required upstream job_language_build has no accepted instance")
            document["language_build_handoff_sha256"] = lang_accepted.sha256
            cat_accepted = accepted_handoff(root, "job_target_catalog")
            if cat_accepted is not None:
                document.setdefault("target_catalog_handoff_sha256", cat_accepted.sha256)
        path = unit.job.write_json(target_artifact, target_filename, document)
        manifest_ref = record.get("manifest")
        return {
            "schema": document.get("schema", ""),
            "artifact": artifact_ref(root, path),
            "index_manifest": manifest_ref,
            "artifacts": _collect_bound_refs(root, document),
            "gaps": document.get("gaps", []),
            "terminal_status": "COMPLETED_WITH_GAPS" if document.get("gaps") else "SUCCEEDED",
        }

    units = (Unit("acceptance.publish_handoff", publish),)
    return Job(
        job_id,
        builtin.name,
        UnitExecutor(units).execute,
        produces=builtin.produces,
        consumes=consumes,
        target_access=(
            TargetAccess.CHECKOUT if job_id == "job_language_build" else TargetAccess.NONE
        ),
        units=units,
        schema_identity=builtin.schema_identity,
        input_identity=lambda _: file_sha256(seed),
    )


def recorded_graph(config, jobs, run_id):
    root = config.runtime.runs_dir / run_id
    inputs = [
        recorded_job(root, name)
        for name in PRODUCERS
        if (root / "data/inputs/artifact-fixture" / (name + ".json")).is_file()
    ]
    present = {job.job_id for job in [*inputs, *jobs]}
    stubs: list[Job] = []
    for job in [*inputs, *jobs]:
        for parent in job.all_dependencies:
            if parent not in present and parent in config.jobs:
                present.add(parent)
                stubs.append(_stub_optional_producer(parent))
    return GraphRunner(config, [*stubs, *inputs, *jobs])
