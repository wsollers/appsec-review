"""The Python files that are copied into the CodeQL containers must start there, where this package isn't installed."""
from __future__ import annotations

from collections.abc import Callable
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from appsec_review.codeql import query_policy, source_only_runner
from appsec_review.jobs.job_codeql_analysis import batch_export, job
from appsec_review.jobs.job_program_reachability import pack_runner
from appsec_review.runtime.artifacts import unseal_tree
from tests.unit.job_program_reachability.support import Run

USER = "1000:1000"
IMAGE_RUNNER_MISSING = f"No such file or directory: '{source_only_runner.IMAGE_RUNNER}'"
# As in the containers, the folder of the script is on the path, which -I would prevent. Site packages and PYTHONPATH are not.
PYTHON = (sys.executable, "-E", "-s", "-S", "-B")


def _graph_export(folder: Path, _monkeypatch: pytest.MonkeyPatch) -> Path:
    job._stage_batch_export_runner(folder / "export", USER)
    return folder / "export"


def _security_queries(folder: Path, _monkeypatch: pytest.MonkeyPatch) -> Path:
    return job._stage_query_runner(folder, USER, query_policy.build_policy("CRITICAL", "cpp", {}))


def _source_only_database(folder: Path, _monkeypatch: pytest.MonkeyPatch) -> Path:
    job._stage_source_only_runner(folder, USER)
    return folder


def _program_reachability(folder: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    staged, run_queries = folder / "staged", pack_runner.run

    def run(scratch: Path, *args: object, **options: object) -> int:
        for path in (scratch / "export").rglob("*.py"):
            copy = staged / path.relative_to(scratch / "export")
            copy.parent.mkdir(parents=True, exist_ok=True)
            copy.unlink(missing_ok=True)
            shutil.copyfile(path, copy)
        return run_queries(scratch, *args, **options)

    monkeypatch.setattr(pack_runner, "run", run)
    try:
        Run(folder / "run", monkeypatch).go()
    finally:
        unseal_tree(folder / "run")
    return staged


@pytest.mark.parametrize(("stage", "names"), [
    (_graph_export, {"_batch_export_runner.py"}),
    (_security_queries, {"query_runner.py", "query_policy.py", "batch_export.py"}),
    (_source_only_database, {"source_only_runner.py"}),
    (_program_reachability, {"_batch_export_runner.py", "batch_export.py"}),
], ids=["graph-export", "security-queries", "source-only-database", "program-reachability"])
def test_every_staged_file_starts_without_the_package(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stage: Callable[[Path, pytest.MonkeyPatch], Path], names: set[str]) -> None:
    files = sorted(stage(tmp_path, monkeypatch).rglob("*.py"))
    assert names <= {path.name for path in files}
    found = subprocess.run([*PYTHON, "-c", "import appsec_review"], cwd=tmp_path, capture_output=True, text=True)
    assert "No module named 'appsec_review'" in found.stderr
    for path in files:
        started = subprocess.run([*PYTHON, str(path), "--help"], cwd=path.parent, capture_output=True, text=True)
        # The source-only runner loads the runner of the image first. Getting that far means that its own imports work.
        assert started.returncode == 0 or IMAGE_RUNNER_MISSING in started.stderr, f"{path.name}: {started.stderr}"


@pytest.mark.parametrize("size", [0, 1, 256 * 1024, 256 * 1024 + 1, 700_000])
def test_the_hash_of_a_result_covers_the_whole_file(tmp_path: Path, size: int) -> None:
    content = bytes(index % 251 for index in range(size))
    (tmp_path / "result").write_bytes(content)
    assert batch_export._sha256(tmp_path / "result") == hashlib.sha256(content).hexdigest()
