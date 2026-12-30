"""Large shards are checked in processes: same results and errors, and nothing survives a stop."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
import errno
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import time

import pytest

from appsec_review.retrieval import (
    EntityKind, IndexIdentity, LogicalIdentity, RelationKind, RelationRecord, index, shard_checkers,
)
from appsec_review.retrieval.worker_process import packed_error
from appsec_review.runtime import host_sizing
from appsec_review.runtime.host_sizing import SQLITE_THREADS
from appsec_review.storage import file_sha256, shard_receipts
from appsec_review.storage.validation import validation_scope

pytestmark = pytest.mark.skipif(not shard_checkers.supported(), reason="shards are checked in threads here")

SNAPSHOT = "target-sha256:" + "2" * 64


def _shard(root: Path, name: str, more_open: int = 0) -> dict:
    """The manifest entry of a sealed shard with one open relation, or more, and one generated source."""
    path = root / "data/indices" / f"{name}.sqlite"
    path.parent.mkdir(parents=True, exist_ok=True)
    inside, outside = (LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"symbol": f"{name}-{side}"})
                       for side in ("inside", "outside"))
    relation = RelationRecord(RelationKind.CALLS, inside.value, outside.value, True, 1.0)
    backing = '{"source_backing":{"path":"data/treesitter/sources/%s.json","sha256":"%s","size_bytes":3},' \
              '"source_domain":"generated"}' % ("a" * 64, "a" * 64)
    with sqlite3.connect(path) as database:
        database.executescript(
            "CREATE TABLE metadata (key, value); CREATE TABLE entities (identity, kind, payload_json);"
            "CREATE TABLE relations (relation_id, source_id, target_id, payload_json);"
            "CREATE TABLE locations (path, file_sha256, producer_location_json);")
        database.executemany("INSERT INTO metadata VALUES (?, ?)", [
            ("schema", index.INDEX_SCHEMA), ("name", "analysis"), ("fingerprint", "f" * 64), ("shard_id", name),
            ("target_snapshot", SNAPSHOT), ("entity_kind_counts", '{"symbol":1}'),
            ("relation_kind_counts", '{"calls":%d}' % (1 + more_open))])
        database.execute("INSERT INTO entities VALUES (?, 'symbol', '{}')", (inside.value,))
        database.execute("INSERT INTO relations VALUES (?, ?, ?, '{}')",
                         (relation.relation_id, inside.value, outside.value))
        database.executemany("INSERT INTO relations VALUES (?, ?, ?, '{}')", (
            (f"calls:sha256:{number:064x}", inside.value, f"symbol:sha256:{number:064x}")
            for number in range(more_open)))
        database.execute("INSERT INTO locations VALUES ('gen/a.c', ?, ?)", ("b" * 64, backing))
    database.close()
    path.chmod(0o444)
    identity = IndexIdentity("analysis", index.INDEX_SCHEMA, file_sha256(path), "f" * 64,
                             path.relative_to(root).as_posix(), {"job": "job_tree_sitter_ast"}, shard_id=name)
    return {field: getattr(identity, field) for field in identity.__slots__}


@pytest.fixture
def run(tmp_path: Path, monkeypatch) -> tuple[Path, list[dict]]:
    monkeypatch.setattr(shard_receipts, "RECEIPT_MIN_BYTES", 0)
    monkeypatch.setattr(shard_receipts, "_SETTLED_NS", 0)
    monkeypatch.setattr(shard_checkers, "PROCESS_MIN_BYTES", 0)
    root = tmp_path / "runs" / "2026-12-02-0030"
    return root, [_shard(root, f"scope-{number}") for number in range(3)]


@pytest.fixture
def started(monkeypatch) -> list[subprocess.Popen]:
    """Every process that was started; the test fails if one is left."""
    processes: list[subprocess.Popen] = []
    start = subprocess.Popen

    def starting(*args, **kwargs):
        processes.append(start(*args, **kwargs))
        return processes[-1]

    monkeypatch.setattr(shard_checkers.subprocess, "Popen", starting)
    yield processes
    assert all(process.returncode is not None for process in processes)


def _checked(run: tuple[Path, list[dict]], *, selected: bool = False):
    root, shards = run
    with validation_scope(root):
        yield from index._verified_shard_payloads(root, shards, {"target_snapshot": SNAPSHOT}, swift_enabled=False,
                                                  selected=selected)


def _receipts(root: Path) -> list[Path]:
    return sorted((root / shard_receipts.RECEIPT_DIRECTORY / "payload").glob("*.json"))


def _before_asking(monkeypatch, act: Callable[[shard_checkers._Checker, str], object]) -> None:
    ask = shard_checkers._Checker.ask

    def asking(self, request):
        act(self, request[1].stem)
        return ask(self, request)

    monkeypatch.setattr(shard_checkers._Checker, "ask", asking)


@pytest.mark.parametrize("selected", [False, True])
def test_processes_return_what_the_check_returns(run, started, monkeypatch, selected: bool) -> None:
    with monkeypatch.context() as patch:
        patch.setattr(shard_checkers, "supported", lambda: False)
        expected = list(_checked(run, selected=selected))
    assert all(found for _, _, found in expected) and not started
    receipts = [path.read_bytes() for path in _receipts(run[0])]
    assert len(receipts) == 3
    for path in _receipts(run[0]):
        path.unlink()

    with monkeypatch.context() as patch:
        patch.setattr(index, "_validate_payload_database", None)  # Not used in this process.
        assert list(_checked(run, selected=selected)) == expected
        assert 1 <= len(started) <= 3 and [path.read_bytes() for path in _receipts(run[0])] == receipts
        # All receipts are there now, so nothing is started.
        started_before = len(started)
        assert list(_checked(run, selected=selected)) == expected and len(started) == started_before


def test_a_refused_shard_raises_the_same_error_and_leaves_no_receipt(run, started, monkeypatch) -> None:
    run[1][1]["shard_id"] = "scope-other"
    errors = []
    for in_processes in (False, True):
        with monkeypatch.context() as patch:
            patch.setattr(shard_checkers, "supported", lambda: in_processes)
            with pytest.raises(ValueError, match="index metadata mismatch: analysis/scope-other") as caught:
                list(_checked(run))
        errors.append((type(caught.value), caught.value.args))
        assert not any(b"scope-other" in path.read_bytes() for path in _receipts(run[0]))
    assert errors[0] == errors[1] and started


@pytest.mark.parametrize("deaths", [1, 2])
def test_a_process_that_dies_is_replaced_once(run, started, monkeypatch, deaths: int) -> None:
    left = [deaths]

    def kill(checker, name):
        if name == "scope-1" and left[0]:
            left[0] -= 1
            checker.process.kill()

    _before_asking(monkeypatch, kill)
    if deaths == 1:
        assert len(list(_checked(run))) == len(_receipts(run[0])) == 3
    else:
        with pytest.raises(RuntimeError, match=r"scope-1.sqlite ended twice without a result \(exit code -9\)"):
            list(_checked(run))
        assert not any(b"scope-1" in path.read_bytes() for path in _receipts(run[0]))


@pytest.mark.parametrize("reason", ["memory", errno.EAGAIN, errno.ENOMEM])
def test_a_shard_is_checked_here_if_a_process_has_no_room_for_it(run, monkeypatch, reason: str | int) -> None:
    if reason == "memory":
        monkeypatch.setattr(shard_checkers._Checker, "ask",
                            lambda self, request: ("failed", packed_error(MemoryError())))
    else:
        def refuse(*_args, **_kwargs):
            raise OSError(reason, os.strerror(reason))

        monkeypatch.setattr(subprocess, "_fork_exec", refuse)
    checked_here = []
    check = index._validate_payload_database
    monkeypatch.setattr(index, "_validate_payload_database",
                        lambda *args, **kwargs: checked_here.append(1) or check(*args, **kwargs))
    assert len(list(_checked(run))) == len(checked_here) == len(_receipts(run[0])) == 3


_NOTING_FINISHED_CHECKS = """
import sys
from appsec_review.retrieval import shard_checkers
check, notes = shard_checkers._check, sys.argv.pop(1)
def noting(request):
    found = check(request)
    with open(notes, "a", encoding="utf-8") as stream:
        stream.write(request[1].stem + "\\n")
    return found
shard_checkers._check = noting
shard_checkers.serve(*map(int, sys.argv[1:]))
"""


def test_a_shard_is_checked_here_if_its_result_cannot_be_packed(run, started, monkeypatch, tmp_path) -> None:
    """Nothing is faked: the check fits the limit, and its result together with the packed copy does not."""
    root = run[0]
    # A single shard is never given to a process.
    shards = [run[1][0], _shard(root, "open", more_open=140_000)]
    monkeypatch.setattr(host_sizing, "SQLITE_THREADS", replace(SQLITE_THREADS, worker_bytes=128 * 1024 ** 2))
    with monkeypatch.context() as patch:
        patch.setattr(shard_checkers, "supported", lambda: False)
        expected = list(_checked((root, shards)))
    receipts = {path: path.read_bytes() for path in _receipts(root)}
    assert len(receipts) == 2
    for path in receipts:
        path.unlink()

    notes, asked, checked_here = tmp_path / "finished", [], []
    start, check = shard_checkers.subprocess.Popen, index._checked_payload
    monkeypatch.setattr(shard_checkers.subprocess, "Popen", lambda command, **options: start(
        [command[0], "-c", _NOTING_FINISHED_CHECKS, str(notes), *command[3:]], **options))
    monkeypatch.setattr(index, "_checked_payload", lambda *request: (
        checked_here.append(request[1].stem), check(*request))[1])
    _before_asking(monkeypatch, lambda checker, name: asked.append(name))
    assert list(_checked((root, shards))) == expected
    assert sorted(notes.read_text(encoding="utf-8").split()) == ["open", "scope-0"], "the check itself had no room"
    assert sorted(asked) == ["open", "scope-0"] and checked_here == ["open"]
    assert {path: path.read_bytes() for path in _receipts(root)} == receipts


def test_a_process_that_crashes_is_reported_with_its_own_exit_code(run, started, monkeypatch) -> None:
    _before_asking(monkeypatch, lambda checker, name: checker._calls.send_bytes(b"not a request"))
    with pytest.raises(RuntimeError, match=r"ended twice without a result \(exit code 1\)"):
        list(_checked(run))


@pytest.mark.parametrize("stop", ["caller", "error"])
def test_a_stop_does_not_wait_for_checks_in_progress(run, started, monkeypatch, stop: str) -> None:
    """The other two processes hang; the caller loses interest, or the first shard is refused."""
    _before_asking(monkeypatch, lambda checker, name: name != "scope-0" and os.kill(
        checker.process.pid, signal.SIGSTOP))
    if stop == "error":
        run[1][0]["fingerprint"] = "0" * 64
    results = _checked(run)
    begun = time.monotonic()
    if stop == "error":
        with pytest.raises(ValueError, match="metadata mismatch"):
            next(results)
    else:
        next(results)
        results.close()
    assert time.monotonic() - begun < 5
    assert len(_receipts(run[0])) == (0 if stop == "error" else 1)


_LEAVE_A_CHECK = """
import sys, threading
from pathlib import Path
from appsec_review.retrieval import index, shard_checkers
checker = shard_checkers._Checker(256 * 1024 ** 2)
print(checker.process.pid, flush=True)
if sys.argv[1] == "busy":
    checker.ask((Path("/"), Path(sys.argv[2]), "x.sqlite", "0" * 64, {
        "name": "analysis", "schema": index.INDEX_SCHEMA, "fingerprint": "0" * 64, "shard_id": "x",
        "producer_job": "x", "target_snapshot": "x", "swift_enabled": True}))
sys.stdin.read()
"""


def _runs(process: Path) -> bool:
    try:
        return process.joinpath("stat").read_text().rsplit(") ", 1)[1][0] != "Z"
    except (FileNotFoundError, ProcessLookupError):
        return False


@pytest.mark.parametrize("state", ["idle", "busy"])
def test_a_process_ends_with_the_one_that_started_it(tmp_path: Path, state: str) -> None:
    os.mkfifo(pipe := tmp_path / "x.sqlite")  # Opening it waits for a writer that never comes.
    parent = subprocess.Popen([sys.executable, "-c", _LEAVE_A_CHECK, state, str(pipe)],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    checker = Path("/proc") / parent.stdout.readline().strip()
    time.sleep(1.5 if state == "busy" else 0)
    assert _runs(checker)
    parent.kill()
    parent.communicate()
    deadline = time.monotonic() + 5
    while _runs(checker):
        assert time.monotonic() < deadline, "the process is still there"
        time.sleep(0.05)
