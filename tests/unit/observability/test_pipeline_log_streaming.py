"""The run-wide pipeline log is scanned as a stream, never loaded whole, when one fact is wanted."""
from __future__ import annotations

import json
from pathlib import Path
import tracemalloc

import pytest

import appsec_review.jobs.job_openvex_export.metrics  # noqa: F401 - the first summary imports it, which takes seconds
from appsec_review.observability import aggregate_run_metrics
from appsec_review.observability.events import PipelineLog
from appsec_review.reporting.telemetry import load_inputs


def _log(root: Path, count: int) -> PipelineLog:
    log = PipelineLog(root)
    for index in range(count):
        log.write("RUN_STARTED" if index == 0 else "OPERATION_PROGRESS", run_id="r1")
    return log


def test_contains_stops_at_the_first_match_and_never_reads_the_file_whole(tmp_path, monkeypatch) -> None:
    """Regression for smoke-cpp run 2026-11-14-0003: poc_generation__begin parsed a 2.06 GB log into memory to
    find RUN_STARTED and was killed by the 5 GiB cgroup limit."""
    log = _log(tmp_path, 6)
    monkeypatch.setattr(Path, "read_bytes", lambda self: pytest.fail("the whole log was read into memory"))
    seen = []

    def wanted(record):
        seen.append(record["sequence"])
        return record["event_type"] == "RUN_STARTED"

    assert log.contains(wanted) and seen == [1]
    assert not log.contains(lambda record: record["event_type"] == "STEP_FAILED")
    assert [record["sequence"] for record in log.iterate()] == [1, 2, 3, 4, 5, 6]


def test_iterate_ignores_a_torn_tail_and_refuses_a_broken_sequence(tmp_path) -> None:
    log = _log(tmp_path, 3)
    with log.path.open("ab") as stream:
        stream.write(b'{"sequence": 4, "event_type": "torn"')
    assert [record["sequence"] for record in log.iterate()] == [1, 2, 3]
    lines = log.path.read_bytes().splitlines(keepends=True)[:3]
    broken = json.loads(lines[1]); broken["sequence"] = 9
    log.path.write_bytes(lines[0] + json.dumps(broken).encode() + b"\n" + lines[2])
    with pytest.raises(ValueError, match="invalid pipeline log sequence"):
        list(log.iterate())
    assert list(PipelineLog(tmp_path / "missing").iterate()) == []


def _lookups(root: Path, count: int, **details) -> PipelineLog:
    log = PipelineLog(root)
    log.write("RUN_STARTED", run_id=root.name)
    log.write("RETRIEVAL_QUERY", run_id=root.name, job_id="retrieval",
              details={"query": "x" * 6000, "terminal_status": "OK", **details})
    started, lookup = log.path.read_bytes().splitlines(keepends=True)
    row = json.loads(lookup)
    log.path.write_bytes(started + b"".join(
        json.dumps(row | {"sequence": number, "event_id": f"{number:064x}"}).encode() + b"\n"
        for number in range(2, count + 2)))
    return log


@pytest.mark.parametrize("read", (aggregate_run_metrics, load_inputs))
def test_lookups_are_counted_without_being_held_in_memory(tmp_path, read) -> None:
    """Regression for DDNet run 2026-12-26-0002: 460,000 lookups made a 1 GB log, and the readers of the last
    steps took about five times that in memory."""
    log = _lookups(tmp_path / "r1", 1000)
    size = log.path.stat().st_size
    _lookups(tmp_path / "small", 1)
    read(tmp_path / "small")  # imports don't count
    tracemalloc.start()
    try:
        result = read(tmp_path / "r1")
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < size / 2
    summary = result if read is aggregate_run_metrics else result.summary
    assert summary["raw_event_counts"]["RETRIEVAL_QUERY"] == summary["event_counts"]["RETRIEVAL_QUERY"] == 1000
    assert read is aggregate_run_metrics or (result.events_read, len(result.events)) == (1001, 1)


def test_a_repeated_lookup_of_one_invocation_is_counted_once(tmp_path) -> None:
    _lookups(tmp_path / "r1", 3, invocation_id="call-1")
    summary = aggregate_run_metrics(tmp_path / "r1")
    assert summary["raw_event_counts"]["RETRIEVAL_QUERY"] == 3
    assert summary["event_counts"]["RETRIEVAL_QUERY"] == 1 and summary["duplicate_lifecycle_records"] == 2
