"""Readers of the assembled packages find them where the assembly job publishes them."""
from __future__ import annotations

from pathlib import Path

from appsec_review.acceptance import funnel as acceptance_funnel
from appsec_review.acceptance import system
from appsec_review.observability import compute_run_funnel
from appsec_review.reporting.sources import RunReader
from tests.unit.published_packages import ASSEMBLY, write_published_packages

_PACKAGE = {"package_id": "finding_lead-1", "kind": "finding_lead", "lead_menu": [{"observation_id": "lead-1"}]}


def _run(tmp_path: Path) -> tuple[Path, Path]:
    run_root = tmp_path / "runs" / "2026-12-16-0001"
    return run_root, write_published_packages(run_root, [_PACKAGE])


def test_the_report_reads_a_published_package(tmp_path: Path) -> None:
    run_root, published = _run(tmp_path)
    path, package = RunReader(run_root).assembled_package("finding_lead-1")
    assert package == _PACKAGE and path.resolve() == (published / "finding_lead-1.json").resolve()


def test_the_acceptance_funnel_reads_published_packages(tmp_path: Path) -> None:
    run_root, _published = _run(tmp_path)
    assert [item.package_id for item in acceptance_funnel._Run(run_root).review_packages] == ["finding_lead-1"]


def test_the_acceptance_check_reads_the_published_manifest(tmp_path: Path) -> None:
    run_root, published = _run(tmp_path)
    assert not [item for item in system.final_artifact_problems(run_root, tmp_path) if ASSEMBLY in str(item)]
    manifest = published / "manifest.json"
    manifest.chmod(0o644)
    manifest.write_text('{"packages": [{}], "content_sha256": "other"}')
    assert any("content_sha256" in str(item) for item in system.final_artifact_problems(run_root, tmp_path))


def test_the_run_funnel_counts_published_packages_before_the_review(tmp_path: Path) -> None:
    run_root, _published = _run(tmp_path)
    assert compute_run_funnel(run_root)["stages"]["review_packages"] == 1
