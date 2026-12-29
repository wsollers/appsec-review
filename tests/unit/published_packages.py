"""A completed package assembly in the layout that ``publish_review_packages_with_manifest`` writes."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from appsec_review.review_packages import _digest
from appsec_review.runtime.artifacts import (
    flip_current_symlink, instance_root, next_attempt_dir, write_instance_status)
from appsec_review.storage import atomic_json

ASSEMBLY = "job_review_package_assembly"


def write_published_packages(run_root: Path, packages: list[dict[str, Any]]) -> Path:
    instance = instance_root(run_root, ASSEMBLY, "default")
    attempt_id, attempt = next_attempt_dir(instance)
    manifest: dict[str, Any] = {"schema": "appsec-review/review-package-manifest/6", "run_id": run_root.name, "packages": [
        {"package_id": item["package_id"], "kind": item["kind"]} for item in packages]}
    digest = _digest(manifest)
    published = attempt / "out" / "review_packages" / digest
    published.mkdir(parents=True)
    for item in packages:
        atomic_json(published / f"{item['package_id']}.json", item)
    atomic_json(published / "manifest.json", {**manifest, "content_sha256": digest})
    (attempt / "gaps.jsonl").write_bytes(b"")
    write_instance_status(
        attempt, run_id=run_root.name, job_id=ASSEMBLY, instance="default", attempt_id=attempt_id,
        terminal_status="SUCCEEDED", started_at="2026-12-16T02:00:00+00:00", completed_at="2026-12-16T02:00:01+00:00",
        duration_ms=1000, gap_count=0)
    flip_current_symlink(instance, attempt_id)
    return published
