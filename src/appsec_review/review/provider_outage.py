"""What a paid step does when the model provider gives no answer.

A cell without an answer waits until the step has nothing else to ask, and is asked once more. So a short outage leaves
no gap. If the share of the step without an answer is then above ``lanes.incomplete_gap_ratio``, the step fails and the
job stops with nothing sealed; a restart asks only for what is missing. Otherwise each package keeps its named gap
(``NOT_CHECKED``).

Fewer than ``STOPPING_PACKAGES`` packages stop the job only if the provider seems to be down: the step got no answer at
all, and neither did any other question of the job since the first miss. So a review isn't stopped at every restart by
one package that always times out.

Only a missing answer counts. A refusal, an unusable answer, a budget and a request that is too large don't.
"""
from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, TypeVar

from appsec_review.inference.errors import is_system_fault
from appsec_review.inference.execution import answered_since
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
STOPPING_PACKAGES = 4
_POLL_SECONDS = 1.0

T = TypeVar("T")
AnsweredElsewhere = Callable[[Iterable[str], float], bool]


class ProviderOutageError(RuntimeError):
    """The provider left too much of the step without an answer, so the step fails instead of leaving gaps."""


class Reply(Enum):
    ANSWERED = "answered"       # whatever the answer was, also a refusal or an unusable one
    MISSING = "missing"
    STORED = "stored"           # an earlier answer
    NO_CALL = "no_call"         # an end that the provider had no part in
    SPENT = "spent"             # a budget ended before an answer
    NOT_ASKED = "not_asked"


_NOT_TRIED = frozenset({Reply.SPENT, Reply.NO_CALL, Reply.NOT_ASKED})      # a second ask that changes nothing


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


def answers_of_job(run_root: Path, job_id: str, attempt_id: str) -> AnsweredElsewhere:
    """Tells whether one of these providers answered any question of the job's attempt since a time."""
    return lambda providers, since: answered_since(run_root, job_id, attempt_id, providers=providers, since=since)


def _stops(packages: int, answered: bool, answered_elsewhere: Callable[[], bool]) -> bool:
    return packages >= STOPPING_PACKAGES or not (answered or answered_elsewhere())


def require_answers(missing: int, asked: int, ratio: float, *, answered: bool,
                    answered_elsewhere: Callable[[], bool]) -> None:
    """``OutageGate.finish`` for a step whose processes share the work, so that none of their gates saw all of it."""
    if missing and missing / asked > ratio and _stops(missing, answered, answered_elsewhere):
        raise _outage(_too_much(missing / asked, ratio))


def cell_reply(outcome: CellOutcome) -> Reply:
    if outcome.no_answer:
        return Reply.MISSING
    if outcome.reused:
        return Reply.STORED
    if not outcome.counts.get("turns"):
        return Reply.NO_CALL
    if outcome.record.status is not CellStatus.SUCCEEDED and any(
            gap.gap_class is GapClass.BUDGET_GAP for gap in outcome.gaps):
        return Reply.SPENT
    return Reply.ANSWERED


class OutageGate:
    """Counts the missing answers of one step and asks for each of them once more. Its cells may run in any thread.

    ``MAX_OUTAGE`` cells in a row without an answer mean that the provider is down. Then nothing new is sent until it was
    quiet for ``QUIET_SECONDS``, and after that no more than ``MAX_OUTAGE`` cells before one of them gets an answer. If none
    does, every caller gets ``ProviderOutageError``. If only a few packages are open and the provider answers elsewhere,
    the step waits and tries again instead.

    A waiting cell keeps its thread. No lock or slot that another cell needs may be taken inside ``run``.
    """

    def __init__(self, ratio: float, *, cancelled: Callable[[], bool] | None = None, max_outage: int = MAX_OUTAGE,
                 answered_elsewhere: AnsweredElsewhere | None = None) -> None:
        self._ratio = float(ratio)
        self._answered_elsewhere = answered_elsewhere or (lambda _providers, _since: False)
        self._cancelled = cancelled or (lambda: False)
        self._broken = False
        self._max_outage = max(1, int(max_outage))
        self._state = threading.Condition()
        self._missing: dict[str, dict[str, bool]] = {}
        self._first_miss: dict[str, tuple[float, frozenset[str]]] = {}
        self._never_asked: set[str] = set()
        self._answered = False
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
            providers: Iterable[str] = (), fallback_follows: bool = False) -> T:
        """The result of ``run``, or of a second ``run`` later on if the provider did not answer the first.

        ``providers``: who can answer ``run``.
        ``fallback_follows``: without an answer the caller asks another model next, under a key of its own. That one counts.
        """
        area = key if group is None else group
        first = self._send(key, area, run, reply, again=False, providers=providers, counts=not fallback_follows)
        if fallback_follows or reply(first) is not Reply.MISSING or not self._wait_for_second(key):
            return first
        return self._second(key, area, run, reply, providers, first)

    def ask_once(self, key: str, run: Callable[[], T], reply: Callable[[T], Reply], *,
                 providers: Iterable[str] = ()) -> T:
        """The result of ``run``. The caller hands in the ones without an answer together, with ``ask_again``."""
        return self._send(key, key, run, reply, again=False, providers=providers)

    def ask_again(self, waiting: Mapping[str, tuple[Callable[[], T], T]], reply: Callable[[T], Reply], *,
                  providers: Iterable[str] = ()) -> dict[str, T]:
        """Ask all of ``waiting`` (how to ask, and the first result) one after the other, after a single quiet time."""
        if not waiting or not self._wait_for_second(next(iter(waiting))):
            return {key: first for key, (_run, first) in waiting.items()}
        return {key: self._second(key, key, run, reply, providers, first) for key, (run, first) in waiting.items()}

    def _second(self, key: str, area: str, run: Callable[[], T], reply: Callable[[T], Reply], providers: Iterable[str],
                first: T) -> T:
        try:
            second = self._send(key, area, run, reply, again=True, providers=providers)
        except CellNotLaunched:
            return first
        return first if reply(second) in _NOT_TRIED else second

    def finish(self, *, stalled: bool = False, never_asked: Iterable[str] = ()) -> dict[str, tuple[str, ...]]:
        """The cells without an answer, by package, or the error that stops the job. Call it when all cells are through.

        ``stalled``: the stage ended because nothing finished any more, so the missing cells were not asked again. The
        packages that it didn't get to then count as open too; ``never_asked`` names those this gate has not seen.
        """
        with self._state:
            missing = {area: tuple(sorted(key for key, gone in cells.items() if gone))
                       for area, cells in sorted(self._missing.items())}
            missing = {area: keys for area, keys in missing.items() if keys}
            share = self._share()
            left = self._never_asked.union(never_asked) if stalled else ()
            if self._failure is None and missing and (stalled or share > self._ratio) and self._must_stop(left):
                self._failure = (f"{share:.0%} of this step got no answer from the model provider before the stage ran "
                                 "into its time limit" if stalled else _too_much(share, self._ratio))
            self._raise_failure()
        return missing

    def _share(self) -> float:
        """The mean over the packages, because a package without its first answer has not asked for the rest yet."""
        areas = [sum(cells.values()) / len(cells) for cells in self._missing.values()]
        return sum(areas) / len(areas) if areas else 0.0

    def _must_stop(self, never_asked: Iterable[str] = ()) -> bool:
        cells = {key for cells in self._missing.values() for key, gone in cells.items() if gone}
        areas = {area for area, cells in self._missing.items() if any(cells.values())}
        misses = [self._first_miss[key] for key in cells]
        providers = {provider for _since, asked in misses for provider in asked}
        return _stops(len(areas.union(never_asked)), self._answered,
                      lambda: self._answered_elsewhere(providers, min(since for since, _asked in misses)))

    def _raise_failure(self) -> None:
        if self._failure is not None:
            raise _outage(self._failure)

    def _send(self, key: str, area: str, run: Callable[[], T], reply: Callable[[T], Reply], *, again: bool,
              providers: Iterable[str], counts: bool = True) -> T:
        with self._slot(again):
            try:
                result = run()
            except BaseException as exc:
                # The step fails now, so the waiting cells must not hold it up or ask again.
                if not isinstance(exc, Exception) or (not isinstance(exc, CellNotLaunched) and is_system_fault(exc)):
                    self._broken = True
                elif isinstance(exc, CellNotLaunched):
                    with self._state:
                        self._never_asked.add(area)
                raise
            got = reply(result)
            if got is Reply.MISSING and not counts:
                return result
            with self._state:
                if got is not Reply.NOT_ASKED and not (again and got in _NOT_TRIED):
                    self._missing.setdefault(area, {})[key] = got is Reply.MISSING
                if got is Reply.MISSING:
                    self._first_miss.setdefault(key, (time.time(), frozenset(providers)))
                self._answered |= got in {Reply.ANSWERED, Reply.STORED}
                if got is Reply.ANSWERED:
                    self._row, self._down, self._probing = 0, False, False
                elif got is Reply.MISSING:
                    self._row += 1
                    if self._row >= self._max_outage:
                        if self._probing and self._must_stop():
                            self._failure = f"the model provider is down: {self._row} requests in a row got no answer"
                        self._row = 0               # otherwise nothing could be sent after the next pause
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
