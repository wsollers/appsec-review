"""Threads that log at the same time share one append: one lock, one write, at most one fsync."""
from __future__ import annotations

import errno
import json
import os
import threading
import time
from multiprocessing import get_context
from pathlib import Path

import pytest

from appsec_review.observability import events
from appsec_review.observability.events import EventLog, PipelineLog
from appsec_review.storage import FileLock, LockUnavailable


def wait_until(condition) -> None:
    deadline = time.monotonic() + 20
    while not condition():
        assert time.monotonic() < deadline
        time.sleep(0.001)


class Writers:
    """Runs each call in its own thread, queued in the order given, and keeps its result or error."""

    def __init__(self, path: Path):
        self.shared = events._shared_append(path)
        self.results: dict[object, object] = {}
        self.threads: list[threading.Thread] = []

    def start(self, name, call) -> None:
        def body() -> None:
            try:
                self.results[name] = call()
            except Exception as error:
                self.results[name] = error

        queued = len(self.shared.waiting)
        self.threads.append(threading.Thread(target=body, daemon=True))
        self.threads[-1].start()
        wait_until(lambda: len(self.shared.waiting) == queued + 1)

    def join(self) -> dict[object, object]:
        for thread in self.threads:
            thread.join(20)
            assert not thread.is_alive()
        return self.results


def emit(log: PipelineLog, number: int, kind: str = "CELL", **details):
    return log.write(kind, run_id="run", details={"number": number, **details})


def group(log: PipelineLog, calls) -> dict[object, object]:
    """Queue all calls while another holder has the file lock, then let them go."""
    log.path.parent.mkdir(parents=True, exist_ok=True)
    writers = Writers(log.path)
    with FileLock(log.lock_path):
        for number, call in enumerate(calls):
            writers.start(number, call)
    return writers.join()


def numbers(log: PipelineLog) -> list[int]:
    records, torn = log.read()  # Checks that the sequences are contiguous.
    assert not torn
    return [record["details"]["number"] for record in records]


@pytest.fixture
def record_writes(monkeypatch):
    sizes: list[int] = []
    real = os.write

    def write(fd, data):
        if len(data) > 1:
            sizes.append(len(data))
        return real(fd, data)

    monkeypatch.setattr(events.os, "write", write)
    return sizes


def test_waiting_threads_are_written_together(tmp_path: Path, record_writes) -> None:
    log = PipelineLog(tmp_path)
    results = group(log, [lambda n=n: emit(log, n) for n in range(24)])
    assert len(record_writes) == 1
    assert numbers(log) == list(range(24))
    records, _ = log.read()
    assert [results[n] for n in range(24)] == records


def test_an_oversized_event_fails_only_its_own_thread(tmp_path: Path) -> None:
    log = PipelineLog(tmp_path)
    padding = {f"p{n}": "x" * 8000 for n in range(events.MAX_RECORD_BYTES // 8000 + 1)}
    results = group(log, [lambda n=n: emit(log, n, **(padding if n in (0, 2) else {})) for n in range(5)])
    assert [n for n in range(5) if isinstance(results[n], ValueError)] == [0, 2]
    assert numbers(log) == [1, 3, 4]


def test_a_write_error_fails_one_event_and_repeats_none(tmp_path: Path, monkeypatch) -> None:
    log = PipelineLog(tmp_path)
    real = os.write
    broken = []

    def write(fd, data):
        lines = bytes(data).splitlines(keepends=True)
        if len(lines) == 6 and not broken:
            broken.append(real(fd, b"".join(lines[:2]) + lines[2][:20]))
            raise OSError(errno.ENOSPC, "full")
        return real(fd, data)

    monkeypatch.setattr(events.os, "write", write)
    results = group(log, [lambda n=n: emit(log, n) for n in range(6)])
    assert [n for n in range(6) if isinstance(results[n], OSError)] == [2]
    assert numbers(log) == [0, 1, 3, 4, 5]
    assert log.read()[0][2]["details"]["log_recovery"] == {"incomplete_tail_bytes": 20}


def test_a_group_is_synced_once_and_a_sync_error_reaches_only_those_that_need_it(tmp_path: Path, monkeypatch) -> None:
    log = PipelineLog(tmp_path)
    calls = []
    monkeypatch.setattr(events.os, "fsync", calls.append)
    kinds = ["CELL", "A_FAILED", "CELL", "B_FAILED"]
    group(log, [lambda n=n: emit(log, n, kinds[n]) for n in range(4)])
    assert len(calls) == 1

    def fail(_fd):
        raise OSError(errno.EIO, "sync")

    monkeypatch.setattr(events.os, "fsync", fail)
    results = group(log, [lambda n=n: emit(log, n, kinds[n]) for n in range(4)])
    assert [n for n in range(4) if isinstance(results[n], OSError)] == [1, 3]
    assert results[1] is not results[3]
    assert numbers(log) == [0, 1, 2, 3] * 2


def test_a_lock_error_fails_one_thread_and_the_next_one_tries_again(tmp_path: Path, monkeypatch) -> None:
    log = PipelineLog(tmp_path)
    real = events._LogLock.acquire
    tries = []

    def acquire(self, deadline):
        real(self, deadline)
        tries.append(1)
        if len(tries) == 1:
            raise LockUnavailable("held")

    monkeypatch.setattr(events._LogLock, "acquire", acquire)
    results = group(log, [lambda n=n: emit(log, n) for n in range(4)])
    assert isinstance(results[0], LockUnavailable)
    assert numbers(log) == [1, 2, 3] and len(tries) == 2


def test_a_group_recovers_a_torn_tail_once(tmp_path: Path) -> None:
    log = PipelineLog(tmp_path)
    emit(log, 0)
    with log.path.open("ab") as stream:
        stream.write(b'{"torn')
    group(log, [lambda n=n: emit(log, n) for n in (1, 2, 3)])
    assert numbers(log) == [0, 1, 2, 3]
    assert ["log_recovery" in record["details"] for record in log.read()[0]] == [False, True, False, False]


def test_an_interrupted_waiter_leaves_and_blocks_no_one() -> None:
    class Interrupted:
        def acquire(self, timeout):
            raise KeyboardInterrupt

        def release(self):
            pass

    shared = events._SharedAppend()
    leading, go = threading.Event(), threading.Event()
    groups: list[list[str]] = []

    def write_group() -> None:
        leading.set()
        assert go.wait(20)
        batches = shared.take()
        groups.append([batch.content for batch in batches])
        for batch in batches:
            batch.settle()

    first = threading.Thread(target=shared.run, args=(events._Batch("first"), write_group), daemon=True)
    first.start()
    assert leading.wait(20)
    interrupted = events._Batch("interrupted")
    interrupted.wake = Interrupted()
    with pytest.raises(KeyboardInterrupt):
        shared.run(interrupted, write_group)
    last = threading.Thread(target=shared.run, args=(events._Batch("last"), write_group), daemon=True)
    last.start()
    wait_until(lambda: len(shared.waiting) == 2)
    go.set()
    for thread in (first, last):
        thread.join(20)
        assert not thread.is_alive()
    assert groups == [["first", "last"]] and shared.leader is None and not shared.waiting


def test_the_log_lock_and_the_file_lock_exclude_each_other(tmp_path: Path) -> None:
    path = tmp_path / "logs" / "log.lock"
    lock = events._LogLock(path)
    lock.acquire(time.monotonic())
    with pytest.raises(LockUnavailable), FileLock(path):
        pass
    lock.release()
    with FileLock(path):
        with pytest.raises(LockUnavailable):
            events._LogLock(path).acquire(time.monotonic())


@pytest.mark.skipif(not hasattr(os, "fork"), reason="os.fork is missing")
def test_a_child_forked_during_an_append_can_log(tmp_path: Path) -> None:
    log = PipelineLog(tmp_path)
    emit(log, 0)
    writers = Writers(log.path)
    with FileLock(log.lock_path):
        writers.start(1, lambda: emit(log, 1))
        writers.start(2, lambda: emit(log, 2))
        child = os.fork()
        if child == 0:
            try:
                emit(log, 3)
                os._exit(0)
            finally:
                os._exit(1)
    writers.join()
    status = []
    wait_until(lambda: (status.append(os.waitpid(child, os.WNOHANG)) or status[-1][0] == child))
    assert status[-1][1] == 0
    assert sorted(numbers(log)) == [0, 1, 2, 3]


def _process(root: str, process: int) -> None:
    log = PipelineLog(Path(root))

    def body(thread: int) -> None:
        for number in range(10):
            log.write("CELL", run_id="run", job_id=f"{process}-{thread}", details={"number": number})

    threads = [threading.Thread(target=body, args=(thread,)) for thread in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


def test_threads_of_several_processes_keep_one_sequence_and_their_own_order(tmp_path: Path) -> None:
    processes = [get_context("spawn").Process(target=_process, args=(str(tmp_path), n)) for n in range(3)]
    for process in processes:
        process.start()
    for process in processes:
        process.join(30)
        assert process.exitcode == 0
    records, torn = PipelineLog(tmp_path).read()
    assert not torn and len(records) == 240
    own: dict[str, list[int]] = {}
    for record in records:
        own.setdefault(record["job_id"], []).append(record["details"]["number"])
    assert len(own) == 24 and all(found == list(range(10)) for found in own.values())


def test_a_local_event_log_shares_appends_too(tmp_path: Path, monkeypatch) -> None:
    log = EventLog(tmp_path / "events.jsonl")
    real = os.write
    writing, go = threading.Event(), threading.Event()
    writes = []

    def write(fd, data):
        writes.append(1)
        writing.set()
        assert go.wait(20)
        return real(fd, data)

    monkeypatch.setattr(events.os, "write", write)
    writers = Writers(log.path)
    first = threading.Thread(target=log.write, args=("CELL",), kwargs={"number": 0}, daemon=True)
    first.start()
    assert writing.wait(20)
    for number in range(1, 9):
        writers.start(number, lambda n=number: log.write("CELL", number=n))
    go.set()
    first.join(20)
    results = writers.join()
    assert len(writes) == 2 and not any(isinstance(result, Exception) for result in results.values())
    lines = [json.loads(line) for line in log.path.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 9
