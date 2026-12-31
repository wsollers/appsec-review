"""Stop before the time limit of the container instead of losing everything that was done. Runs in the native tool image."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import Executor, wait


def in_time(pool: Executor, work: Callable[[dict], dict], units: list[dict], seconds: float) -> list[dict]:
    """The results of the units that began within ``seconds``. The caller asks for the others again."""
    begun = [pool.submit(work, unit) for unit in units]
    wait(begun, timeout=seconds)
    pool.shutdown(cancel_futures=True)
    return [one.result() for one in begun if not one.cancelled()]
