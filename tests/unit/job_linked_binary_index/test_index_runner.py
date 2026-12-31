"""The program that runs in the container, with a small program in place of the tool."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time

import pytest

from appsec_review.jobs.job_codeql_analysis import batch_export
from appsec_review.jobs.job_linked_binary_index import index_runner as runner
from appsec_review.jobs.job_program_reachability import pack_runner
from appsec_review.reachability import peelf_index, recorded_index
from appsec_review.reachability.recorded_index import RecordedIndex

from .support import Tool, sha256, small_index

BINARY, SYMBOLS = b"a binary", b"its symbols"


class Container:
    def __init__(self, folder: Path) -> None:
        self.scratch, self.work = folder / "scratch", folder / "work"
        self.staged = self.scratch / runner.STAGED
        self.staged.mkdir(parents=True)
        self.work.mkdir()
        self.binary, self.symbols = (self.scratch / runner.TARGET / name for name in (runner.IMAGE_FILE, runner.SYMBOLS_FILE))
        self.binary.parent.mkdir()
        self.binary.write_bytes(BINARY)
        self.symbols.write_bytes(SYMBOLS)
        self.tool = Tool(folder / "tool")
        self.tool.change(index=str(small_index(folder / "made", sha256(BINARY), sha256(SYMBOLS))))
        self.request = {"tool": str(self.tool.path), "tool_sha256": self.tool.sha256, "binary": "app.exe", "symbols": "app.pdb",
                        "binary_sha256": sha256(BINARY), "symbols_sha256": sha256(SYMBOLS), "seconds": 30, "threads": 6,
                        "disk_mb": 1, "ram_mb": 100, "enough_ram_mb": 100, "memory_wait_seconds": 0, "host_memory_mb": 0,
                        "windows_host": False, "memory_overhead_mb": 0}

    def run(self, **request: object) -> dict:
        (self.staged / runner.REQUEST).write_text(json.dumps({**self.request, **request}))
        assert runner.run(self.scratch, self.work) == 0
        found = json.loads((self.scratch / "output" / runner.RESULT).read_text())
        assert (self.recording.exists()) == (found["outcome"] == runner.INDEXED)
        return found

    @property
    def recording(self) -> Path:
        return self.scratch / "output" / runner.RECORDING


@pytest.fixture
def container(tmp_path):
    return Container(tmp_path)


def test_the_tool_reads_the_binary_and_a_recording_of_its_index_is_kept(container):
    found = container.run()
    assert (found["outcome"], found["reason"], found["exit_code"]) == (runner.INDEXED, "", 0)
    assert (found["tool_version"], found["tool_commit"], found["index_gaps"]) == ("1.0", "c1", 0)
    assert found["recording_sha256"] == sha256(container.recording.read_bytes())
    assert found["index_bytes"] > found["recording_bytes"] == container.recording.stat().st_size
    assert found["counts"]["sites"] == len(list(RecordedIndex(container.recording).sites())) == 1
    words, environment = container.tool.asked
    assert words == ["export", "--mode", "audit", "--image", str(container.binary), "--debug", str(container.symbols),
                     "--output", str(container.work / "index"), "--threads", "6", "--timings", "phases"]
    assert environment["TEMP"] == environment["TMP"] == str(container.work / "tmp")


def test_an_index_with_gaps_is_used(container):
    container.tool.change(exit=3, says="bad allocation for one table")
    found = container.run()
    assert (found["outcome"], found["exit_code"]) == (runner.INDEXED, 3)


@pytest.mark.parametrize("code", [1, 2, 139])
def test_a_failed_export_gives_no_recording_even_if_it_left_an_index(container, code):
    container.tool.change(exit=code, says="cannot read the symbols")
    found = container.run()
    assert (found["outcome"], found["exit_code"]) == (runner.EXPORT_FAILED, code)
    assert found["reason"] == f"the export ended with exit code {code}: cannot read the symbols"


def test_the_time_limit_ends_the_export(container):
    container.tool.change(sleeps=30)
    found = container.run(seconds=1)
    assert found["outcome"] == runner.TOO_LITTLE_TIME and "ended after 1 seconds: the time limit passed" in found["reason"]


def test_the_wait_for_memory_does_not_count_as_time_of_the_export(container, monkeypatch):
    grant = runner._HostMemory.grant

    def slow(memory):
        time.sleep(1.2)
        return grant(memory)
    monkeypatch.setattr(runner._HostMemory, "grant", slow)
    container.tool.change(sleeps=0.5)
    assert container.run(seconds=1.6)["outcome"] == runner.INDEXED


def test_a_full_disk_ends_the_export(container, monkeypatch):
    monkeypatch.setattr(pack_runner, "_DISK_SECONDS", 0)
    monkeypatch.setattr(runner, "_LEFT_MB", 10**12)
    container.tool.change(sleeps=30)
    found = container.run()
    assert found["outcome"] == runner.TOO_LITTLE_DISK and "MB of disk space were left" in found["reason"]


@pytest.mark.parametrize("code, says", [(1, "peelf-index: bad allocation"), (1, "out of memory"), (137, "killed")])
def test_a_memory_limit_that_ends_the_export_is_named(container, code, says):
    container.tool.change(exit=code, says=says)
    found = container.run()
    assert (found["outcome"], found["exit_code"]) == (runner.TOO_LITTLE_MEMORY, code)
    assert found["reason"] == f"the export got no more memory, the container may use 100 MB (exit code {code}: {says})"


@pytest.mark.parametrize("request_, outcome, reason", [
    ({"tool_sha256": "0" * 64}, runner.WRONG_TOOL, "not the configured one"),
    ({"tool": "/not/there"}, runner.WRONG_TOOL, "doesn't start"),
    ({"symbols_sha256": "0" * 64}, runner.WRONG_INPUT, "app.pdb arrived with"),
    ({"disk_mb": 10**12}, runner.TOO_LITTLE_DISK, "the export needs 1000000000000 MB"),
], ids=("other tool", "no tool", "damaged input", "little disk"))
def test_nothing_starts_if_something_is_wrong(container, request_, outcome, reason):
    found = container.run(**request_)
    assert found["outcome"] == outcome and reason in found["reason"] and container.tool.asked is None


def test_nothing_starts_if_the_host_has_too_little_memory(container, monkeypatch):
    monkeypatch.setattr(pack_runner, "_windows_memory", lambda **_: (65536, 5000))
    found = container.run(windows_host=True, host_memory_mb=65536, ram_mb=8192, enough_ram_mb=8192, memory_overhead_mb=1024)
    assert found["outcome"] == runner.TOO_LITTLE_MEMORY and "can give programs 5000 MB more memory" in found["reason"]
    assert container.tool.asked is None and found["host_memory"]["free_mb"] == 5000


def test_memory_that_holds_cached_files_does_not_delay_an_export(container, monkeypatch):
    monkeypatch.setattr(pack_runner, "_windows_memory", lambda promised=False: (65536, 28_000 if promised else 1500))
    found = container.run(windows_host=True, host_memory_mb=65536, ram_mb=8192, enough_ram_mb=4096)
    assert (found["outcome"], found["host_memory"]["free_mb"]) == (runner.INDEXED, 28_000)


def test_a_tool_with_another_schema_is_refused(container):
    container.tool.change(version={"schema_version": 4, "version": "2.0"})
    found = container.run()
    assert (found["outcome"], found["reason"]) == (runner.WRONG_TOOL, "the tool writes schema 4, but 3 is needed")
    assert found["tool_version"] == "2.0" and container.tool.asked is None


@pytest.mark.parametrize("manifest", [{"finished": False}, {"schema_version": 4}, {"mode": "functions"}, {"gaps": 5}],
                         ids=lambda value: next(iter(value)))
def test_an_index_that_cannot_be_read_gives_no_recording(container, tmp_path, manifest):
    container.tool.change(index=str(small_index(tmp_path / "bad", sha256(BINARY), sha256(SYMBOLS), **manifest)))
    found = container.run()
    assert (found["outcome"], found["exit_code"]) == (runner.UNREADABLE, 0)


def test_an_index_of_another_binary_is_refused(container, tmp_path):
    container.tool.change(index=str(small_index(tmp_path / "other", "9" * 64, sha256(SYMBOLS))))
    found = container.run()
    assert found["outcome"] == runner.UNREADABLE and "the index is about a binary with the SHA-256 999" in found["reason"]


def test_too_little_memory_to_read_the_index_is_named_as_that(container, monkeypatch):
    def fail(_index, path):
        path.write_bytes(b"half")
        raise MemoryError
    monkeypatch.setattr(recorded_index, "record", fail)
    assert container.run()["outcome"] == runner.TOO_LITTLE_MEMORY


def test_it_runs_without_the_application_and_loads_no_module_of_the_build(container, tmp_path):
    for module in (runner, pack_runner, batch_export, peelf_index, recorded_index):
        shutil.copyfile(module.__file__, container.staged / Path(module.__file__).name)
    (container.staged / runner.REQUEST).write_text(json.dumps(container.request))
    planted = tmp_path / "started"
    for folder in (container.binary.parent, container.work):
        for name in ("pack_runner", "peelf_index", "hashlib"):
            (folder / f"{name}.py").write_text(f"open({str(planted)!r}, 'w')\nraise SystemExit(9)\n")
    done = subprocess.run([sys.executable, "-I", "-S", str(container.staged / "index_runner.py"), str(container.scratch), str(container.work)],
                          env={"PATH": "/usr/bin", "PYTHONPATH": str(container.binary.parent)}, cwd=container.binary.parent, capture_output=True, text=True, timeout=60)
    assert (done.returncode, done.stdout.strip()) == (0, "indexed"), done.stderr
    assert container.recording.is_file() and not planted.exists()
