"""Container time that is read from the receipts of finished containers."""
from __future__ import annotations

import json

import pytest

from appsec_review.jobs.job_lean_determination.measure import Meter
from appsec_review.lean.contracts import LEAN_TOOL_ID


def _receipt(tool: str, started: str, completed: str) -> bytes:
    """The fields of appsec-review/container-execution/1 that say which tool ran and when."""
    return json.dumps({"schema": "appsec-review/container-execution/1", "tool_id": tool, "exit_code": 0,
                       "started_at": f"2026-01-01T00:00:{started}Z", "completed_at": f"2026-01-01T00:00:{completed}Z"}).encode()


def test_container_time_comes_from_the_times_in_the_receipts():
    meter = Meter()
    with meter.measure() as use:
        meter.receipt(_receipt(LEAN_TOOL_ID, "01.250", "03.000"))
        meter.receipt(_receipt("tool-native-cpp", "03.000", "03.500"))
    assert (use.lean, use.native, use.lean_runs, use.native_runs) == (pytest.approx(1.75), pytest.approx(0.5), 1, 1)
