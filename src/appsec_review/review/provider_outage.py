"""What a paid step does when the model provider gives no answer.

A cell without an answer waits until the step has nothing else to ask, and is asked once more. So a short outage leaves
no gap. If the share of the step without an answer is then above ``lanes.incomplete_gap_ratio``, the step fails and the
job stops with nothing sealed; a restart asks only for what is missing. At or below that share each package keeps its
named gap (``NOT_CHECKED``).

Only a missing answer counts. A refusal, an unusable answer, a budget and a request that is too large don't.
"""
from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from enum import Enum
from typing import TYPE_CHECKING, TypeVar

from appsec_review.inference.errors import is_system_fault
from appsec_review.interchange import GapCode, producer_gap
from appsec_review.review.cells import CellNotLaunched, CellOutcome
from appsec_review.review.lead_first_check import MAX_OUTAGE
from appsec_review.review.models import CellStatus, GapClass
from appsec_review.runtime import execution_safety as safety
from appsec_review.runtime.capacity import idle_worker

if TYPE_CHECKING:
    from appsec_review.runtime.units import UnitContext

NOT_CHECKED = "not checked: no answer from the provider"
QUIET_SECONDS = 120.0       # nothing else was asked for so long: the step is through, or its provider is down
# The share without an answer that a run without an inference review allows; it has no lanes.incomplete_gap_ratio.
DEFAULT_GAP_RATIO = 0.25
_POLL_SECONDS = 1.0

T = TypeVar("T")


class ProviderOutageError(RuntimeError):
    """The provider left too much of the step without an answer, so the step fails instead of leaving gaps."""


class Reply(Enum):
    ANSWERED = "answered"       # whatever the answer was, also a refusal or an unusable one
    MISSING = "missing"
    STORED = "stored"           # an earlier answer, or an end the provider had no part in
    SPENT = "spent"             # a budget ended before an answer
    NOT_ASKED = "not_asked"


def record_unanswered(unit: UnitContext, packages: Iterable[str]) -> None:
    """One named gap for each package with a cell the provider never answered."""
    for package in sorted(set(packages)):
        unit.job.record_gap(
            producer_gap(GapCode.OUTPUT_MISSING, f"{NOT_CHECKED} ({unit.unit_id})", unit_id=unit.unit_id,
                         scope_id=package, retryable=True),
            unit_id=unit.unit_id, code=GapCode.OUTPUT_MISSING.value, retryable=True)


def _too_much(share: float, ratio: float) -> str:
    return f"{share:.0%} of this step got no answer from the model provider, more than the allowed {ratio:.0%}"


def _outage(reason: str) -> ProviderOutageError:
    return ProviderOutageError(reason + ". The answers so far are kept for a restart.")


def require_answers(missing: int, asked: int, ratio: float) -> None:
    """``OutageGate.finish`` for a step whose processes share the work, so that none of their gates saw all of it."""
    if missing and missing / asked > ratio:
        raise _outage(_too_much(missing / asked, ratio))


def cell_reply(outcome: CellOutcome) -> Reply:
    if outcome.no_answer:
        return Reply.MISSING
    if outcome.reused or not outcome.counts.get("turns"):
        return Reply.STORED
    if outcome.record.status is not CellStatus.SUCCEEDED and any(
            gap.gap_class is GapClass.BUDGET_GAP for gap in outcome.gaps):
        return Reply.SPENT
    return Reply.ANSWERED


class OutageGate:
    """Counts the missing answers of one step and asks for each of them once more. Its cells may run in any thread.

    ``MAX_OUTAGE`` cells in a row without an answer mean that the provider is down. Then nothing new is sent until it was
    quiet for ``QUIET_SECONDS``, and after that no more than ``MAX_OUTAGE`` cells before one of them gets an answer. If none
    does, every caller gets ``ProviderOutageError``.

    A waiting cell keeps its thread. No lock or slot that another cell needs may be taken inside ``run``.
    """

    def __init__(self, ratio: float, *, cancelled: Callable[[], bool] | None = None, max_outage: int = MAX_OUTAGE) -> None:
        self._ratio = float(ratio)
        self._cancelled = cancelled or (lambda: False)
        self._broken = False
        self._max_outage = max(1, int(max_outage))
        self._state = threading.Condition()
        self._missing: dict[str, dict[str, bool]] = {}
        self._asked_again: set[str] = set()
        self._active = 0
        self._new_waiting = 0
        self._row = 0
        self._down = False
        self._probing = False
        self._round = 0
        self._quiet_since = time.monotonic()
        self._failure: str | None = None

    def ask(self, key: str, run: Callable[[], T], reply: Callable[[T], Reply], *, group: str | None = None,
            fallback_follows: bool = False) -> T:
        """The result of ``run``, or of a second ``run`` later on if the provider did not answer the first.

        ``fallback_follows``: without an answer the caller asks another model next, under a key of its own. That one counts.
        """
        area = key if group is None else group
        first = self._send(key, area, run, reply, again=False, counts=not fallback_follows)
        if fallback_follows or reply(first) is not Reply.MISSING or not self._wait_for_second(key):
            return first
        try:
            second = self._send(key, area, run, reply, again=True)
        except CellNotLaunched:
            return first
        return first if reply(second) in {Reply.SPENT, Reply.NOT_ASKED} else second

    def finish(self, *, stalled: bool = False) -> dict[str, tuple[str, ...]]:
        """The cells without an answer, by package, or the error that stops the job. Call it when all cells are through.

        ``stalled``: the stage ended because nothing finished any more, so the missing cells were not asked again.
        """
        with self._state:
            missing = {area: tuple(sorted(key for key, gone in cells.items() if gone))
                       for area, cells in sorted(self._missing.items())}
            missing = {area: keys for area, keys in missing.items() if keys}
            share = self._share()
            if self._failure is None and missing and (stalled or share > self._ratio):
                self._failure = (f"{share:.0%} of this step got no answer from the model provider before the stage ran "
                                 "into its time limit" if stalled else _too_much(share, self._ratio))
            self._raise_failure()
        return missing

    def _share(self) -> float:
        """The mean over the packages, because a package without its first answer has not asked for the rest yet."""
        areas = [sum(cells.values()) / len(cells) for cells in self._missing.values()]
        return sum(areas) / len(areas) if areas else 0.0

    def _raise_failure(self) -> None:
        if self._failure is not None:
            raise _outage(self._failure)

    def _send(self, key: str, area: str, run: Callable[[], T], reply: Callable[[T], Reply], *, again: bool,
              counts: bool = True) -> T:
        with self._slot(again):
            try:
                result = run()
            except BaseException as exc:
                # The step fails now, so the waiting cells must not hold it up or ask again.
                if not isinstance(exc, Exception) or (not isinstance(exc, CellNotLaunched) and is_system_fault(exc)):
                    self._broken = True
                raise
            got = reply(result)
            if got is Reply.MISSING and not counts:
                return result
            with self._state:
                if got is not Reply.NOT_ASKED and not (again and got is Reply.SPENT):
                    self._missing.setdefault(area, {})[key] = got is Reply.MISSING
                if got is Reply.ANSWERED:
                    self._row, self._down, self._probing = 0, False, False
                elif got is Reply.MISSING:
                    self._row += 1
                    if self._row >= self._max_outage:
                        if self._probing:
                            self._failure = f"the model provider is down: {self._row} requests in a row got no answer"
                        self._down = True
        return result

    @contextmanager
    def _slot(self, again: bool) -> Iterator[None]:
        with self._state:
            if not self._may_send(again):
                self._new_waiting += not again
                try:
                    with idle_worker():
                        while not self._may_send(again) and not self._pause():
                            pass
                finally:
                    self._new_waiting -= not again
            self._raise_failure()
            self._active += 1
        try:
            yield
        finally:
            with self._state:
                self._active -= 1
                self._quiet_since = time.monotonic()
                self._state.notify_all()

    def _may_send(self, again: bool) -> bool:
        if self._failure is not None:
            return True
        if self._down:
            return False
        # What was never asked goes first: a second ask is the last one.
        return not self._probing or (self._active + self._row < self._max_outage and not (again and self._new_waiting))

    def _wait_for_second(self, key: str) -> bool:
        with self._state:
            if key in self._asked_again:
                return False
            self._asked_again.add(key)
            here = self._round
            with idle_worker():
                while self._round == here and self._failure is None:
                    if self._pause():
                        return False
            return True

    def _pause(self) -> bool:
        """Wait a moment, and open the next round if nothing is being asked. True if the step was cancelled."""
        if self._broken or self._cancelled():
            return True
        quiet = time.monotonic() - self._quiet_since
        if not self._active and quiet >= QUIET_SECONDS:
            if not self._probing and (self._down or self._share() > self._ratio):
                self._probing, self._row = True, 0
            self._down = False
            self._round += 1
            self._quiet_since = time.monotonic()
            self._state.notify_all()
            return False
        self._state.wait(_POLL_SECONDS if self._active else max(0.0, min(_POLL_SECONDS, QUIET_SECONDS - quiet)))
        safety.check_running()
        return self._broken or self._cancelled()
