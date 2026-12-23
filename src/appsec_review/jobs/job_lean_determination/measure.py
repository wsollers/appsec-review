"""Time that the tools of this job use, counted separately for every step."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
import json
import threading
import time
from typing import Any, Literal, TypeVar

from appsec_review.lean.asking import printable
from appsec_review.lean.contracts import LEAN_TOOL_ID
from appsec_review.lean.determination.identity import Cost

from .records import LeanUse, Step, StepKind, StepResult

T = TypeVar("T")


@dataclass
class Use:
    """What one step used. Seconds, until it is read as a record."""

    wall: float = 0.0
    cpu: float = 0.0
    lean: float = 0.0
    native: float = 0.0
    lean_runs: int = 0
    native_runs: int = 0

    def add(self, other: Use) -> None:
        """Count a step inside this one. Its wall and CPU time are already part of this one's."""
        self.lean += other.lean
        self.native += other.native
        self.lean_runs += other.lean_runs
        self.native_runs += other.native_runs

    @property
    def cost(self) -> Cost:
        container = _ms(self.lean, self.lean_runs) + _ms(self.native, self.native_runs)
        return Cost(max(_ms(self.wall, 0), container), container, cost_microusd=0)

    @property
    def lean_use(self) -> LeanUse:
        """``waited_ms`` is an estimate: the time in which neither this thread nor a container worked.

        Nearly all of it is waiting for a free slot, because only a few Lean containers may run on a host
        at once. The rest is reading and writing files.
        """
        idle = self.wall - self.cpu - self.lean - self.native
        return LeanUse(self.lean_runs, _ms(self.lean, self.lean_runs), _ms(max(0.0, idle), 0) if self.lean_runs else 0)


def _ms(seconds: float, runs: int) -> int:
    """Milliseconds. A container that ran took at least one, so that a run is never read as none."""
    return max(1 if runs else 0, round(seconds * 1000))


class Meter:
    """Adds up container time for the step that the current thread is in.

    ``measure`` belongs only around tool work. Around a model call the time spent waiting for the answer
    would count as waiting for Lean.
    """

    def __init__(self) -> None:
        self._local = threading.local()

    def watch(self, owner: Any, kind: Literal["lean", "native"]) -> None:
        """Time every container that ``owner.execute`` starts."""
        owner.execute = self._timed(owner.execute, kind)

    def _timed(self, execute: Callable[..., Any], kind: str) -> Callable[..., Any]:
        def timed(*args: Any, **kwargs: Any) -> Any:
            started = time.monotonic()
            try:
                return execute(*args, **kwargs)
            finally:
                self._count(kind, time.monotonic() - started)
        return timed

    def receipt(self, data: bytes) -> None:
        """Count a container from the receipt it left, where its runner cannot be watched."""
        found = json.loads(data)
        started, ended = (datetime.fromisoformat(found[name]) for name in ("started_at", "completed_at"))
        self._count("lean" if found["tool_id"] == LEAN_TOOL_ID else "native", max(0.0, (ended - started).total_seconds()))

    def _count(self, kind: str, seconds: float) -> None:
        use = getattr(self._local, "use", None)
        if use is not None:
            setattr(use, kind, getattr(use, kind) + seconds)
            setattr(use, f"{kind}_runs", getattr(use, f"{kind}_runs") + 1)

    @contextmanager
    def measure(self) -> Iterator[Use]:
        """Collect what is used until the block ends, also when it raises. Read it after the block."""
        outer, use = getattr(self._local, "use", None), Use()
        self._local.use = use
        started, cpu = time.monotonic(), time.thread_time()
        try:
            yield use
        finally:
            use.wall, use.cpu = time.monotonic() - started, time.thread_time() - cpu
            self._local.use = outer
            if outer is not None:
                outer.add(use)

    def step(self, kind: StepKind, folder: str, work: Callable[[], T],
             read: Callable[[T], tuple[StepResult, str]]) -> tuple[T | None, Step]:
        """Do one thing and record what it cost. When it fails there is no value, and the step says why."""
        problem, value = None, None
        with self.measure() as use:
            try:
                value = work()
            except Exception as error:  # noqa: BLE001 - it is recorded, and other work goes on
                problem = f"{type(error).__name__}: {error}"
        result, detail = (StepResult.FAILED, problem) if problem is not None else read(value)
        return value, Step(kind, result, printable(detail, 20_000), use.cost, use.lean_use, folder)


class Preparation:
    """Work done once for many claims, such as compiling the models. No single claim pays for it."""

    def __init__(self, meter: Meter) -> None:
        self.meter = meter
        self.done: list[tuple[Cost, LeanUse]] = []

    def __call__(self, work: Callable[[], T]) -> T:
        with self.meter.measure() as use:
            value = work()
        self.done.append((use.cost, use.lean_use))
        return value


def added_up(rows: Iterable[tuple[Cost, LeanUse]]) -> tuple[Cost, LeanUse]:
    rows = tuple(rows)
    return (Cost(sum(cost.wall_ms for cost, _ in rows), sum(cost.container_ms for cost, _ in rows), cost_microusd=0),
            sum((lean for _, lean in rows), LeanUse()))
