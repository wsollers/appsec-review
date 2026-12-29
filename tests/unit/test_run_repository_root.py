"""The repository root of a run, whether or not the run sits in a per-product folder."""
from __future__ import annotations

import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.jobs.job_lean_finding_verification import obligations
from appsec_review.reporting.suite import _run_extractor
from appsec_review.storage import repository_root_of_run

RUN_FOLDERS = pytest.mark.parametrize("run_folder", ["runs/2026-12-12-0001", "runs/product-a/2026-12-12-0001"])


@RUN_FOLDERS
def test_repository_root_is_the_folder_that_holds_runs(tmp_path: Path, run_folder: str) -> None:
    assert repository_root_of_run(tmp_path / run_folder) == tmp_path


def test_the_nearest_runs_folder_counts(tmp_path: Path) -> None:
    assert repository_root_of_run(tmp_path / "runs" / "checkout" / "runs" / "r") == tmp_path / "runs" / "checkout"


@RUN_FOLDERS
def test_moved_target_source_is_found_beside_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_folder: str
) -> None:
    source = tmp_path / "targets" / "app" / "main.c"
    source.parent.mkdir(parents=True)
    source.write_bytes(b"int main(void);\n")
    run_root = tmp_path / run_folder
    run_root.mkdir(parents=True)
    manifest = run_root / "manifest.json"
    manifest.write_text("{}")
    location = {"path": "main.c", "file_sha256": hashlib.sha256(source.read_bytes()).hexdigest()}
    core = SimpleNamespace(
        target_root=tmp_path / "gone" / "app",
        find=lambda **_query: {"results": [{"identity": "source-1", "location": location}]},
        read_excerpt=lambda **_query: {"results": []},
        close=lambda: None,
    )
    monkeypatch.setattr(obligations, "open_source_context_core", lambda *_args, **_kwargs: core)
    monkeypatch.setattr(obligations, "retrieval_limits", lambda _ctx: None)
    ctx = SimpleNamespace(run_root=run_root, input_manifest_path=manifest, target_root=None, repository_root=None)
    assert obligations._read_source_lines_by_path(ctx, ["main.c"])["main.c"][0] == "int main(void);"


@RUN_FOLDERS
def test_report_finds_a_container_target_path_beside_runs(tmp_path: Path, run_folder: str) -> None:
    source = tmp_path / "targets" / "app-for-root-test" / "main.c"
    source.parent.mkdir(parents=True)
    source.write_text("int main(void);\n")
    run_root = tmp_path / run_folder
    run_root.mkdir(parents=True)
    texts, origins = _run_extractor._load_run_source_texts_ro(
        run_root, {"main.c"}, "/opt/app/targets/app-for-root-test")
    assert texts == {"main.c": "int main(void);\n"}
    assert origins == {"main.c": "target_snapshot_ro"}
