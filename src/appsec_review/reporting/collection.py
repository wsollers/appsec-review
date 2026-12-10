"""Operator receipt for a sealed collection; never a review or a finding."""
from __future__ import annotations

import json
from pathlib import Path

from appsec_review.config.collection import PUBLICATION_JOB
from appsec_review.jobs.artifacts import DATASET_AUDIT_REPORT, REVIEW_INDEX_MANIFEST
from appsec_review.runtime.artifacts import completed_instances
from appsec_review.storage import file_sha256


def collection_result(root: Path, attempt_id: str, config_sha: str) -> dict:
    for instance, attempt, status in completed_instances(root, PUBLICATION_JOB):
        if (instance == status["instance"] == "default" and attempt.name == attempt_id
                and status["run_id"] == root.name and status["job_id"] == PUBLICATION_JOB
                and status["attempt_id"] == attempt_id and status["resolved_config_sha256"] == config_sha
                and status["terminal_status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}):
            break
    else:
        raise ValueError("collection has no accepted catalog publication for this attempt and configuration")
    outputs = json.loads((attempt / "result.json").read_bytes())["outputs"]
    publication, audit = outputs["publish.inventory_index"], outputs["audit.inventory"]
    if audit["audit_status"] != "PASSED":
        raise ValueError("collection requires a passed inventory audit")
    result = {"review_performed": False, "message": "Collection only; review not performed.",
              "inventory_rows": audit["row_count"],
              "run_id": root.name, "attempt_id": attempt_id, "target_snapshot": status["source_fingerprint"],
              "resolved_config_sha256": config_sha}
    for key, artifact, name, pin in (
        ("catalog", REVIEW_INDEX_MANIFEST, "index-manifest.json", publication["index_manifest"]),
        ("inventory", DATASET_AUDIT_REPORT, "inventory.json", audit["artifact"]),
    ):
        path = attempt / "out" / artifact.name / name
        if path.resolve() != path or not path.is_file() or path.stat().st_mode & 0o222:
            raise ValueError(f"collection publication is missing or unsealed: {artifact.name}")
        relative = path.relative_to(root.resolve()).as_posix()
        if relative != pin["path"] or file_sha256(path) != pin["sha256"]:
            raise ValueError(f"collection publication disagrees with its accepted receipt: {artifact.name}")
        result[key] = {"path": relative, "sha256": pin["sha256"]}
    return result
