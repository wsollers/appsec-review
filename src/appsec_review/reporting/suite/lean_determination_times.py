"""How long jobs took from start to end, read from the log of the run.

What the log does not show stays unknown. A job that was copied from an earlier run has no start in this
one, and an attempt that was interrupted has no end.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from appsec_review.observability.events import PipelineLog
from appsec_review.reporting.telemetry.inputs import JOB_TERMINALS, event_timestamp


@dataclass(frozen=True, slots=True)
class JobTime:
    """Every attempt of a job that the log shows starting.

    An attempt without an end counts up to its last entry in the log, so the time is then a lower bound.
    """

    attempts: int = 0
    without_end: int = 0
    milliseconds: int = 0

    def __add__(self, other: JobTime) -> JobTime:
        return JobTime(self.attempts + other.attempts, self.without_end + other.without_end,
                       self.milliseconds + other.milliseconds)


def job_times(run_root: Path, jobs: Iterable[str]) -> Mapping[str, JobTime] | None:
    """The time of each job in the given order, or nothing at all if the log is missing or damaged."""
    times = dict.fromkeys(jobs, JobTime())
    started: dict[tuple[str, str], datetime | None] = {}
    last: dict[tuple[str, str], datetime] = {}
    ended: dict[tuple[str, str], datetime | None] = {}
    log = PipelineLog(run_root)
    if not log.path.is_file():
        return None
    try:
        for event in log.iterate():
            key, kind = (str(event.get("job_id")), str(event.get("attempt_id"))), event.get("event_type")
            if key[0] not in times or kind == "JOB_REUSED":
                continue
            stamp = event_timestamp(event.get("timestamp"))
            if kind == "JOB_STARTED":
                started.setdefault(key, stamp)
            elif kind in JOB_TERMINALS:
                ended[key] = stamp
            if stamp:
                last[key] = max(stamp, last.get(key, stamp))
    except (OSError, ValueError):
        return None
    for key, begun in started.items():
        end = ended.get(key)
        complete = begun is not None and end is not None and end >= begun
        until = end if complete else last.get(key)
        took = (until - begun) // timedelta(milliseconds=1) if begun and until else 0
        times[key[0]] += JobTime(1, 0 if complete else 1, took)
    return times
