"""``job_program_reachability`` with real CodeQL on a small program, in a Linux and in a Windows container.

The database is built once, with the Linux image: CodeQL reads it on both systems. The Windows case needs
``APPSEC_LIVE_WINDOWS_CODEQL``, a TOML file with the host's ``windows_analysis`` table, such as its local overlay.
``APPSEC_LIVE_CODEQL_RAM_MB`` lowers the memory for a busy machine; a container gets 1024 MB more than that.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tomllib
from typing import Any
import uuid

import pytest

from appsec_review.reachability.pack import ORDER
from appsec_review.reachability.published import published_stores
from appsec_review.reachability.query import query
from appsec_review.runtime.artifacts import unseal_tree
from tests.test_live_program_calls import codeql_image
from tests.unit.job_program_reachability.support import Run

RAM_MB = int(os.environ.get("APPSEC_LIVE_CODEQL_RAM_MB", "3000"))
WINDOWS = os.environ.get("APPSEC_LIVE_WINDOWS_CODEQL")
PROGRAM = {"main.cpp": """\
extern "C" long recv(int, void *, unsigned long, int);
struct Handler { virtual ~Handler() {} virtual void take(char *text) = 0; };
void parse(char *text) { text[0] = 1; }
struct Parser : Handler {
  void take(char *text) override { parse(text); }
};
void unused(char *text) { text[0] = 2; }
int main() {
  char buffer[64];
  recv(3, buffer, sizeof buffer, 0);
  Handler *handler = new Parser;
  handler->take(buffer);
  delete handler;
}
"""}
LINES = {"parse": 3, "take": 5, "unused": 7}


@pytest.fixture(scope="module")
def database(tmp_path_factory: pytest.TempPathFactory) -> Path:
    folder = tmp_path_factory.mktemp("database")
    image = codeql_image(folder)
    (folder / "source").mkdir()
    for path, text in PROGRAM.items():
        (folder / "source" / path).write_text(text)
    container = f"live-program-job-{uuid.uuid4().hex[:8]}"
    memory = f"{RAM_MB + 1024}m"
    try:
        done = subprocess.run(
            ["docker", "run", "--rm", "--name", container, "--network", "none", "--memory", memory, "--memory-swap", memory,
             "--cpus", "2", "--user", "1000:1000", "-e", "HOME=/tmp", "-v", f"{folder}:/work", "--entrypoint",
             "/opt/codeql/codeql", image.image_id, "database", "create", "/work/db", "--language=cpp",
             "--source-root=/work/source", "--command=g++ -c main.cpp -o /tmp/main.o", f"--ram={RAM_MB}", "--threads=2"],
            capture_output=True, text=True, timeout=400, check=False)
    finally:
        subprocess.run(["docker", "kill", container], capture_output=True, check=False)
    assert done.returncode == 0, done.stdout[-2000:] + done.stderr[-2000:]
    return folder / "db"


def _contents(folder: Path) -> dict[str, bytes]:
    return {str(path.relative_to(folder)): path.read_bytes() for path in sorted(folder.rglob("*")) if path.is_file()}


def _windows_settings() -> dict[str, Any]:
    if WINDOWS is None:
        pytest.skip("APPSEC_LIVE_WINDOWS_CODEQL names no settings of a Windows container engine")
    table = tomllib.loads(Path(WINDOWS).read_text(encoding="utf-8"))["jobs"]["job_codeql_analysis"]["settings"]["windows_analysis"]
    # The database is copied into the container, so a small disk is enough.
    return {**table, "enabled": True, "concurrency": 1, "disk_gb": 20}


@pytest.mark.time_budget(1800, reason="builds a CodeQL database and compiles the whole pack")
@pytest.mark.parametrize("windows", [False, True], ids=["linux", "windows"])
def test_live_the_job_builds_the_store_of_a_finished_database(tmp_path: Path, monkeypatch, request, windows: bool) -> None:
    settings = _windows_settings() if windows else False
    finished = request.getfixturevalue("database")
    if shutil.disk_usage(tmp_path).free < 20 * 1024 ** 3:
        pytest.skip("less than 20 GB of free disk space")
    run = Run(tmp_path, monkeypatch, windows=settings, finished=finished, source=PROGRAM, max_memory_mb=RAM_MB, attempts=1)
    before = _contents(run.databases[0])
    try:
        (row,) = run.go()["databases"]
        assert {entry["query"]: entry["reason"] for entry in row["queries"] if not entry["finished"]} == {}
        assert [entry["query"] for entry in row["queries"]] == list(ORDER)
        assert _contents(run.databases[0]) == before

        answers = tmp_path / "answers"
        query(published_stores(run.root, run.metadata).paths,
              [{"item": name, "path": "main.cpp", "line": line} for name, line in LINES.items()], answers)
        states = {answer["item"]: answer["result"] for answer in map(json.loads, answers.read_text().splitlines())}
        assert states == {"parse": "reachable", "take": "reachable", "unused": "not_reachable"}
        print(json.dumps({entry["query"]: entry["seconds"] for entry in row["queries"]}))
    finally:
        unseal_tree(tmp_path)
