"""Shared test fixtures for job_inference_security_review unit tests."""

from __future__ import annotations

import time
import pytest
import appsec_review.review.budget as budget_mod


@pytest.fixture(autouse=True)
def _monotonic_wall_clock_for_wsl(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent WSL2 Hyper-V CLOCK_REALTIME micro-slews from regressing default JobBudget wall clock."""
    real_time = time.time
    high_water = real_time()

    def _nonregressing_time() -> float:
        nonlocal high_water
        now = real_time()
        if now < high_water:
            return high_water
        high_water = now
        return now

    orig_init = budget_mod.JobBudget.__init__

    def _patched_init(self, root, limits, *, clock=real_time, **kwargs):
        effective_clock = _nonregressing_time if clock is real_time else clock
        return orig_init(self, root, limits, clock=effective_clock, **kwargs)

    monkeypatch.setattr(budget_mod.JobBudget, "__init__", _patched_init)
