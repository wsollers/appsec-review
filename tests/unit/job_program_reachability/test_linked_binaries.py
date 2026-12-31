"""Stores with what ``job_linked_binary_index`` read from the linked binaries of the build."""
from __future__ import annotations

from contextlib import closing
import errno
import json
from pathlib import Path
import re
import signal
import sqlite3
import subprocess

import pytest

from appsec_review.jobs.artifacts import LINKED_BINARY_INDEX_SUMMARY, LINKED_BINARY_RECORDINGS
from appsec_review.jobs.job_program_reachability import add_evidence, linked_binaries
from appsec_review.reachability.evidence import SCHEMA as EVIDENCE
from appsec_review.reachability.identity import EVIDENCE_FOLDER, BinaryEvidence, producer
from appsec_review.reachability.export import KEY_VERSION
from appsec_review.reachability.peelf_index import SINGLE, Result, Site, Symbol
from appsec_review.reachability.published import published_stores
from appsec_review.reachability.recorded_index import record
from appsec_review.storage import file_sha256
from tests.reachability.test_binary_index import Fake
from tests.unit.job_program_reachability.support import JOB, ROOT, SERVER, Run, completed, module

GAME, TOOLS = "1" * 64, "4" * 64
PLUGIN = "src/parse.cpp:20"      # nothing in the source calls it
UNUSED = "says about calls isn't used"


def recording(path: Path, sha256: str) -> None:
    """In the binary, ``main`` calls ``plugin_init`` through a pointer."""
    main, plugin = Symbol("main", "D:\\Build\\src\\main.cpp", 1), Symbol("plugin_init", "D:\\Build\\src\\parse.cpp", 20)
    index = Fake({1: ([main],), 2: ([plugin],)}, sha256=sha256)
    index._sites = [Site("indirect", ((main.path, 3),), (index.symbols.index(main),), (Result(frozenset({2}), SINGLE, True),), True)]
    record(index, path)


def reviewed(folder: Path, monkeypatch, *, binaries=(GAME,), database: str = "nightly", captured: bool = True,
             index: bool = False) -> Run:
    """A run that ``captured`` the database "nightly", and read these binaries of the build that made ``database``."""
    run = Run(folder, monkeypatch, index=index)
    path = next((run.root / "jobs").rglob("plan.json"))
    document = json.loads(path.read_text())
    if captured:
        document["scopes"][0].update(mode="imported", external_database_id="nightly", external_database_path="/databases/nightly")
    path.write_text(json.dumps(document))
    published, rows = completed(run.root, LINKED_BINARY_INDEX_SUMMARY), []
    recordings = published.parent / LINKED_BINARY_RECORDINGS.name
    recordings.mkdir()
    for sha256 in binaries:
        file = recordings / f"{sha256[0]}.jsonl.gz"
        recording(file, sha256)
        rows.append({"path": f"bin/{sha256[0]}.exe", "sha256": sha256, "database": database, "recording": file.name,
                     "recording_sha256": file_sha256(file)})
    rows.append({"path": "bin/failed.exe", "sha256": "5" * 64, "database": database, "recording": None, "recording_sha256": None})
    (published / "linked-binaries.json").write_text(json.dumps({"schema": LINKED_BINARY_INDEX_SUMMARY.schema, "binaries": rows}))
    return run


def file_of(run: Run, sha256: str = GAME) -> Path:
    return next(run.root.rglob(f"{sha256[0]}.jsonl.gz"))


def damage(run: Run, sha256: str = GAME) -> None:
    """The recording is cut off, and the job published it like that."""
    path = file_of(run, sha256)
    path.write_bytes(path.read_bytes()[:-30])
    summary = next(run.root.rglob("linked-binaries.json"))
    document = json.loads(summary.read_text())
    for row in document["binaries"]:
        if row["sha256"] == sha256:
            row["recording_sha256"] = file_sha256(path)
    summary.write_text(json.dumps(document))


def by_hand(run: Run, *, listed: str) -> None:
    folder = run.metadata / EVIDENCE_FOLDER / SERVER
    folder.mkdir(parents=True)
    (folder / "binaries.txt").write_text(f"{listed}\n")
    (folder / "server.jsonl").write_text("".join(json.dumps(row) + "\n" for row in (
        {"schema": EVIDENCE, "build": "server", "key_version": KEY_VERSION, "database_sha256": SERVER, "tool": "reader",
         "tool_version": "4", "binary": "bin/server", "binary_sha256": listed, "symbols_sha256": None}, {"kind": "end", "rows": 0})))


def content(run: Run) -> dict[str, list[tuple]]:
    """All rows of the published store."""
    (path,) = published_stores(run.root, run.metadata).paths
    with closing(sqlite3.connect(path)) as store:
        tables = [name for name, in store.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
        return {name: sorted(map(repr, store.execute(f'SELECT * FROM "{name}"'))) for name in tables}


def test_what_the_binary_says_about_calls_is_in_the_store(tmp_path, monkeypatch):
    without = Run(tmp_path / "without", monkeypatch)
    without.go()
    run = reviewed(tmp_path / "with", monkeypatch)
    (database,) = run.go()["databases"]
    assert (without.answers(PLUGIN), run.answers(PLUGIN)) == ({PLUGIN: "not_reachable"}, {PLUGIN: "reachable"})
    assert not any("no binary evidence" in gap or UNUSED in gap for gap in run.gaps())
    (found,) = database["linked_binaries"]
    assert (found["path"], found["sha256"], found["recording_sha256"]) == ("bin/1.exe", GAME, file_sha256(file_of(run)))
    assert found["summary"]["binary_sha256"] == GAME and database["evidence_files"] == 0

    run.containers.runs.clear()
    (again,) = run.go()["databases"]
    assert again["reused"] and again["linked_binaries"] == database["linked_binaries"] and run.containers.runs == []


def test_another_recording_needs_another_store_but_no_query(tmp_path, monkeypatch):
    run = reviewed(tmp_path, monkeypatch)
    (first,) = run.go()["databases"]
    run.containers.runs.clear()
    recording(file_of(run).with_name("new"), GAME)
    file_of(run).unlink()
    summary = next(run.root.rglob("linked-binaries.json"))
    summary.write_text(json.dumps({**json.loads(summary.read_text()), "binaries": []}))
    (second,) = run.go()["databases"]
    assert not second["reused"] and "linked_binaries" not in second and first["stores"] != second["stores"]
    assert run.answers(PLUGIN) == {PLUGIN: "not_reachable"} and run.containers.runs == []


def test_a_run_without_recordings_has_the_same_identity_as_before(tmp_path, monkeypatch):
    run = reviewed(tmp_path, monkeypatch, binaries=())
    plain = module.external_input_identity(run.root, run.metadata, ROOT)
    made = producer(pack_sha256="p", release="r", source_fingerprint="s", declared=(), evidence=BinaryEvidence((), ()))
    assert made == producer(pack_sha256="p", release="r", source_fingerprint="s", declared=(), evidence=BinaryEvidence((), ()),
                            linked=linked_binaries.LinkedBinaries().identity())
    for path in run.root.glob("jobs/job_linked_binary_index/default/current"):
        path.unlink()
    assert module.external_input_identity(run.root, run.metadata, ROOT) == plain
    run.go()
    assert not any(UNUSED in gap for gap in run.gaps())


@pytest.mark.parametrize("index", (True, False, None), ids=("on", "off", "unknown"))
def test_an_index_job_without_an_accepted_output_is_a_gap_only_if_it_is_on(tmp_path, monkeypatch, index):
    run = Run(tmp_path, monkeypatch, index=index)
    (database,) = run.go()["databases"]
    assert [gap.partition(": ")[2] for gap in database["gaps"] if UNUSED in gap] == ([
        "what the linked binary of this build says about calls isn't used: job_linked_binary_index has no accepted output",
    ] if index else [])
    assert any(UNUSED in gap for gap in run.gaps()) is bool(index)
    # No retry: that would repeat the jobs that read the store at every restart.
    assert json.loads((run.root / "jobs" / JOB / "default/current/status.json").read_text())["retry_required"] is False
    assert "linked_binaries" not in database and run.answers(PLUGIN) == {PLUGIN: "not_reachable"}
    assert linked_binaries.linked_binaries(run.root, "server", BinaryEvidence((), ()), missing="why").identity() is None


def test_the_output_of_an_index_job_that_is_on_is_used_and_no_gap(tmp_path, monkeypatch):
    run = reviewed(tmp_path, monkeypatch, index=True)
    run.go()
    assert run.answers(PLUGIN) == {PLUGIN: "reachable"} and not any(UNUSED in gap for gap in run.gaps())


def test_the_store_is_the_same_whether_the_index_job_is_off_or_has_no_output(tmp_path, monkeypatch):
    off, on = (Run(tmp_path / str(index), monkeypatch, index=index).go()["databases"][0] for index in (False, True))
    assert on["stores"] == off["stores"] and on["gaps"] != off["gaps"]


def test_without_recordings_the_plan_of_codeql_is_not_asked(tmp_path, monkeypatch):
    run = reviewed(tmp_path, monkeypatch, binaries=())
    monkeypatch.setattr(linked_binaries, "captured_database", no_scope)
    run.go()
    assert not any(UNUSED in gap for gap in run.gaps())


def failing(monkeypatch, *outcomes: object) -> list[int]:
    """What the process that adds the evidence does, one after the other."""
    waiting, real, tries = list(outcomes), subprocess.run, []

    def run(command, **options):
        if add_evidence.__name__ not in command:
            return real(command, **options)
        tries.append(1)
        outcome = waiting.pop(0) if waiting else None
        if isinstance(outcome, BaseException):
            raise outcome
        return real(command, **options) if outcome is None else subprocess.CompletedProcess(command, outcome, "", "error: why")
    monkeypatch.setattr(module.subprocess, "run", run)
    return tries


def no_scope(*_args):
    raise ValueError("the CodeQL job's plan has no scope")


PROBLEMS = {"damaged", "changed", "crash", "timeout", "disk", "killed", "summary", "plan"}


@pytest.mark.parametrize("problem, reason, retried, retryable", [
    ("damaged", "isn't whole|can't be read|damaged", 1, False),
    ("changed", "isn't the one that the job published", 0, False),
    ("crash", "error: why", 1, False),
    ("timeout", "took longer than", 1, False),
    ("disk", "No space left", 2, True),
    ("killed", "error: why", 2, True),
    ("summary", "linked binary of this build .* schema", 0, False),
    ("plan", "linked binary of this build .* no scope", 0, False),
], ids=lambda value: value if value in PROBLEMS else "")
def test_a_failure_gives_the_store_without_it_and_a_named_gap(tmp_path, monkeypatch, problem, reason, retried, retryable):
    run = reviewed(tmp_path, monkeypatch)
    outcomes = {"crash": [1], "timeout": [subprocess.TimeoutExpired("x", 1)], "killed": [-signal.SIGKILL] * 2,
                "disk": [OSError(errno.ENOSPC, "No space left on device")] * 2}.get(problem, [])
    if problem == "damaged":
        damage(run)
    elif problem == "changed":
        file_of(run).write_bytes(b"other")
    elif problem == "summary":
        next(run.root.rglob("linked-binaries.json")).write_text('{"schema": "other/9", "binaries": []}')
    elif problem == "plan":
        monkeypatch.setattr(linked_binaries, "captured_database", no_scope)
    tries = failing(monkeypatch, *outcomes)
    (database,) = run.go()["databases"]
    assert run.answers(PLUGIN) == {PLUGIN: "not_reachable"} and "linked_binaries" not in database and len(tries) == retried
    (gap,) = [gap for gap in run.gaps() if UNUSED in gap]
    assert re.search(reason, gap)
    assert dict(zip(database["gaps"], database["retry"] + [False] * 9))[next(gap for gap in database["gaps"] if UNUSED in gap)] is retryable
    assert any("no binary evidence" in gap for gap in run.gaps())


def test_the_store_after_a_failure_is_the_one_without_it_and_the_next_attempt_tries_again(tmp_path, monkeypatch):
    run = reviewed(tmp_path, monkeypatch)
    failing(monkeypatch, 1)
    run.go()
    after_failure = content(run)
    run.containers.runs.clear()
    run.go()
    assert run.answers(PLUGIN) == {PLUGIN: "reachable"} and run.containers.runs == []
    file_of(run).write_bytes(b"other")      # no evidence process at all
    run.go()
    assert content(run) == after_failure


def test_a_fault_of_the_machine_that_passes_costs_nothing(tmp_path, monkeypatch):
    run = reviewed(tmp_path, monkeypatch)
    tries = failing(monkeypatch, OSError(errno.EIO, "Input/output error"))
    run.go()
    assert len(tries) == 2 and run.answers(PLUGIN) == {PLUGIN: "reachable"} and not any(UNUSED in gap for gap in run.gaps())


def test_one_damaged_recording_does_not_cost_the_others(tmp_path, monkeypatch):
    run = reviewed(tmp_path, monkeypatch, binaries=(TOOLS, GAME))
    damage(run, TOOLS)
    (database,) = run.go()["databases"]
    assert [row["sha256"] for row in database["linked_binaries"]] == [GAME] and run.answers(PLUGIN) == {PLUGIN: "reachable"}
    assert [gap for gap in run.gaps() if UNUSED in gap and "bin/4.exe" in gap]


@pytest.mark.parametrize("options", [{"database": "weekly"}, {"captured": False}], ids=["another build", "a database that the run made"])
def test_binaries_of_another_build_are_not_used(tmp_path, monkeypatch, options):
    run = reviewed(tmp_path, monkeypatch, **options)
    (database,) = run.go()["databases"]
    assert "linked_binaries" not in database and run.answers(PLUGIN) == {PLUGIN: "not_reachable"}


@pytest.mark.parametrize("listed, unused", [(GAME, False), (TOOLS, True)], ids=["same binary", "other binary"])
def test_files_that_were_placed_by_hand_count_more(tmp_path, monkeypatch, listed, unused):
    run = reviewed(tmp_path, monkeypatch)
    by_hand(run, listed=listed)
    (database,) = run.go()["databases"]
    assert database["evidence_files"] == 1 and "linked_binaries" not in database
    assert any("binaries.txt" in gap and UNUSED in gap for gap in run.gaps()) is unused
