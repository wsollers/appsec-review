"""What a paid step does when the model provider gives no answer.

A question without an answer waits until the step has nothing else to ask. Then the provider gets a tiny question of its
own (``HealthCheck``). While that stays unanswered it is repeated, for at most ``inference.provider_wait_seconds``; after
that the provider is down and the job stops with nothing sealed. A restart asks only for what is missing. Once the
provider answers, the open questions are asked once more. What is still open then concerns those questions and not the
provider, so their packages keep a named gap (``NOT_CHECKED``).

At the end the step also fails if at least ``STOPPING_PACKAGES`` packages are open and their share is above
``lanes.incomplete_gap_ratio``: with a provider that works, that is a fault of ours. The setting can be changed at a
restart.

Only a missing answer counts. A refusal, an unusable answer, a budget and a request that is too large don't.
"""
from __future__ import annotations

import hashlib
import math
import os
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Generic, TypeVar

from appsec_review.config.inference_settings import InferenceSettings, run_inference_setting
from appsec_review.inference import Infer, ReviewModelRequest
from appsec_review.inference.errors import is_provider_outage, is_system_fault
from appsec_review.inference.execution import CallContext, Execution
from appsec_review.inference.recording import MODE_ENVIRONMENT, answers_to_reuse, unrecorded
from appsec_review.interchange import GapCode, producer_gap
from appsec_review.review.cells import CellNotLaunched, CellOutcome
from appsec_review.review.lead_first_check import MAX_OUTAGE
from appsec_review.review.models import CellStatus, GapClass
from appsec_review.runtime import execution_safety as safety
from appsec_review.runtime.capacity import idle_worker
from appsec_review.stall import provider_refusing

if TYPE_CHECKING:
    from appsec_review.runtime.units import UnitContext

NOT_CHECKED = "not checked: no answer from the provider"
QUIET_SECONDS = 120.0       # nothing else was asked for so long: the step is through, or its provider is down
WAIT_SECONDS = float(InferenceSettings().provider_wait_seconds)
CHECK_SECONDS = 30.0        # between two health questions
HEALTH_TIMEOUT_SECONDS = 120
HEALTH_SCHEMA = "appsec-review/provider-health/1"
# The share without an answer that a run without an inference review allows; it has no lanes.incomplete_gap_ratio.
DEFAULT_GAP_RATIO = 0.25
STOPPING_PACKAGES = 4
_MOST_ASKS = 3
_POLL_SECONDS = 1.0

T = TypeVar("T")
Model = tuple[str, str, str]        # provider, model, reasoning


class ProviderOutageError(RuntimeError):
    """The provider is down or left too much of the step without an answer, so the step fails instead of leaving gaps."""


class Reply(Enum):
    ANSWERED = "answered"       # whatever the answer was, also a refusal or an unusable one
    MISSING = "missing"
    STORED = "stored"           # an earlier answer, which doesn't show that the provider works
    NO_CALL = "no_call"         # an end that the provider had no part in
    SPENT = "spent"             # a budget ended before an answer
    NOT_ASKED = "not_asked"


_NOT_TRIED = frozenset({Reply.SPENT, Reply.NO_CALL, Reply.NOT_ASKED})      # a second ask that changes nothing


def not_checked(where: str) -> str:
    return f"{NOT_CHECKED} ({where})"


def record_unanswered(unit: UnitContext, packages: Iterable[str]) -> None:
    """One named gap for each package with a cell the provider never answered, see ``OutageGate.finish``."""
    for package in sorted(packages):
        unit.job.record_gap(
            producer_gap(GapCode.OUTPUT_MISSING, not_checked(unit.unit_id), unit_id=unit.unit_id,
                         scope_id=package, retryable=True),
            unit_id=unit.unit_id, code=GapCode.OUTPUT_MISSING.value, retryable=True)


def _outage(reason: str) -> ProviderOutageError:
    return ProviderOutageError(reason + " The answers so far are kept for a restart.")


def require_answers(packages: int, share: float, ratio: float) -> None:
    """Fail the step if ``packages`` open packages, ``share`` of what it had to ask, are too many."""
    if packages >= STOPPING_PACKAGES and share > ratio:
        raise _outage(f"{share:.0%} of this step got no answer, although the model provider works. "
                      f"lanes.incomplete_gap_ratio allows {ratio:.0%}; find the cause, or change it at the restart.")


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


def models_of(*profiles: object) -> tuple[Model, ...]:
    """The models of these profiles or cell specs, without the missing ones."""
    return tuple(dict.fromkeys((str(item.provider), str(item.model), str(item.reasoning))       # type: ignore[attr-defined]
                               for item in profiles if item))


@dataclass(frozen=True)
class HealthCheck:
    """Asks a model for a word, to learn whether its provider works.

    The call has its receipt and its events like any other, but it never uses a recorded answer and leaves none.
    """

    infer: Infer
    run_root: Path
    run_id: str
    job_id: str
    attempt_id: str

    def wait_seconds(self) -> float:
        found = run_inference_setting(self.run_root, "provider_wait_seconds")
        return WAIT_SECONDS if found is None else float(found)

    def answered(self, models: Iterable[Model]) -> bool:
        """Whether one of ``models`` answers, in whatever way."""
        return os.environ.get(MODE_ENVIRONMENT) == "replay" or any(map(self._answers, models))

    def _answers(self, model: Model) -> bool:
        provider, name, reasoning = model
        text = f'This only checks that the service works. Reply with {{"schema": "{HEALTH_SCHEMA}", "status": "OK"}}.'
        request = ReviewModelRequest(
            schema=HEALTH_SCHEMA, role="provider-health", persona="none", stack_profile="none",
            guidance_bundle_sha256=hashlib.sha256(text.encode()).hexdigest(), guidance_text=text,
            task_input={"reply_with": "OK"}, transcript=(), provider=provider, model=name, reasoning=reasoning,
            max_input_tokens=32_000, max_output_tokens=2_048, cell_id="provider-health")
        context = CallContext(self.run_root, self.run_id, self.job_id, self.attempt_id, "provider-health", "provider-health")
        try:
            Execution(max_calls=1, timeout_seconds=HEALTH_TIMEOUT_SECONDS, context=context, refusal_models=()).call(
                unrecorded(self.infer), request, timeout_seconds=HEALTH_TIMEOUT_SECONDS)
        except Exception as exc:
            if is_system_fault(exc):
                raise
            return not is_provider_outage(exc)
        return True


class _Service:
    """What this process knows about the models that can answer a question: one health check at a time for all its steps."""

    def __init__(self, models: tuple[Model, ...]) -> None:
        self._names = ", ".join(dict.fromkeys(f"{name} of {provider}" for provider, name, _reasoning in models))
        self._state = threading.Condition()
        self._answered_at = self._failed_at = self._gave_up_at = -math.inf
        self._row = 0
        self._checking = False

    def answered(self) -> None:
        with self._state:
            self._answered_at, self._row = time.monotonic(), 0
            self._state.notify_all()

    def missed(self) -> float:
        with self._state:
            self._row += 1
            return time.monotonic()

    def silent_since(self) -> float | None:
        """Since when the provider seems to be down, if it does: nothing should be sent before it answered again."""
        with self._state:
            return self._answered_at if self._row >= MAX_OUTAGE or self._failed_at > self._answered_at else None

    def wait_until_up(self, since: float, check: Callable[[], bool], wait: float, stopped: Callable[[], bool]) -> bool:
        """Return as soon as there was an answer after ``since``: whether a health check had failed before that."""
        with idle_worker():
            while not self._known(since) and not stopped():
                with self._state:
                    if self._checking:
                        self._pause(_POLL_SECONDS)
                        continue
                    self._checking = True
                try:
                    with provider_refusing():
                        self._check(check, wait, stopped)
                finally:
                    with self._state:
                        self._checking = False
                        self._state.notify_all()
        with self._state:
            return self._failed_at > since

    def _known(self, since: float) -> bool:
        with self._state:
            if self._answered_at <= since < self._gave_up_at:
                raise _outage(f"The model provider is down: {self._names} didn't answer a tiny question either, however "
                              "often it was asked within inference.provider_wait_seconds. If other models of the "
                              "provider answer, it may no longer offer this one.")
            return self._answered_at > since

    def _check(self, check: Callable[[], bool], wait: float, stopped: Callable[[], bool]) -> None:
        end = time.monotonic() + wait
        while True:
            begun = time.monotonic()
            if check():
                return self.answered()
            with self._state:
                now = time.monotonic()
                if self._answered_at > begun:       # another question got its answer in the meantime
                    return
                self._failed_at = now
                if now >= end:
                    self._gave_up_at, self._row = now, 0
                    return
                again = min(now + CHECK_SECONDS, end)
                while (left := again - time.monotonic()) > 0:
                    if self._answered_at > begun or stopped():
                        return
                    self._pause(min(_POLL_SECONDS, left))

    def _pause(self, seconds: float) -> None:
        self._state.wait(seconds)
        safety.check_running()


_services: dict[tuple[Model, ...], _Service] = {}
_services_lock = threading.Lock()


def _forget_services() -> None:
    """For a forked child, which has none of the parent's threads."""
    global _services, _services_lock
    _services, _services_lock = {}, threading.Lock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_forget_services)


def _service(models: tuple[Model, ...]) -> _Service:
    with _services_lock:
        return _services.setdefault(models, _Service(models))


@dataclass(frozen=True)
class Sent(Generic[T]):
    """What one ask gave. ``missed_at`` is set if the provider did not answer."""

    result: T
    missed_at: float | None
    reuse: Callable[[], None]       # lets the next ask use the answers that this one got before the provider failed


class OutageGate:
    """Counts the missing answers of one step and asks for each of them once more. Its cells may run in any thread.

    A waiting cell keeps its thread. No lock or slot that another cell needs may be taken around ``ask``.
    """

    def __init__(self, ratio: float, *, health: HealthCheck, cancelled: Callable[[], bool] | None = None) -> None:
        self._ratio, self._health, self._wait = float(ratio), health, health.wait_seconds()
        self._cancelled = cancelled or (lambda: False)
        self._broken = False
        self._begun = time.monotonic()
        self._state = threading.Condition()
        self._missing: dict[str, dict[str, bool]] = {}
        self._never_asked: set[str] = set()
        self._active = 0
        self._quiet_since = self._begun
        self._first_round = True
        self._failure: ProviderOutageError | None = None

    def ask(self, key: str, run: Callable[[], T], reply: Callable[[T], Reply], *, models: tuple[Model, ...],
            group: str | None = None, fallback_follows: bool = False, fallback_for: str | None = None) -> T:
        """The result of ``run``, or of a second ``run`` later on if the provider did not answer the first.

        ``models``: the ones that ``run`` asks until one of them answers.
        ``fallback_follows``: without an answer the caller asks another model next, under a key of its own and with this
        one as ``fallback_for``. Then only that one counts; if it is never asked, this one stays without an answer.
        """
        sent = self.send(key, run, reply, models=models, group=group, fallback_follows=fallback_follows,
                         fallback_for=fallback_for)
        return self.ask_again(key, run, reply, sent, models=models, group=group)

    def send(self, key: str, run: Callable[[], T], reply: Callable[[T], Reply], *, models: tuple[Model, ...],
             group: str | None = None, fallback_follows: bool = False, fallback_for: str | None = None,
             again: bool = False) -> Sent[T]:
        """Ask once. A caller that may not wait at this point hands the result to ``ask_again`` later."""
        area, service = key if group is None else group, _service(models)
        while (since := service.silent_since()) is not None and not self._stopping():
            self._until_up(service, models, max(since, self._begun))
        with self._sending(area), answers_to_reuse() as noted:
            result = run()
        got = reply(result)
        if got is Reply.ANSWERED and noted.only_reused:
            got = Reply.STORED
        if got is Reply.ANSWERED:
            service.answered()
        if got is not Reply.NOT_ASKED and not ((again or fallback_for) and got in _NOT_TRIED):
            with self._state:
                cells = self._missing.setdefault(area, {})
                cells[key] = got is Reply.MISSING
                if fallback_for:
                    cells.pop(fallback_for, None)
        if got is Reply.MISSING and fallback_follows:
            return Sent(result, None, noted)
        return Sent(result, service.missed() if got is Reply.MISSING else None, noted)

    def settle(self, key: str, *, group: str | None = None) -> None:
        """A fallback of ``key`` need not be asked, because an earlier answer serves the question as well."""
        with self._state:
            self._missing.setdefault(key if group is None else group, {})[key] = False

    def ask_again(self, key: str, run: Callable[[], T], reply: Callable[[T], Reply], sent: Sent[T], *,
                  models: tuple[Model, ...], group: str | None = None) -> T:
        """What ``sent`` gave, or a later answer once the provider is known to work."""
        if sent.missed_at is None or not self._first_round_over():
            return sent.result
        for asked in range(1, _MOST_ASKS + 1):
            was_down = self._until_up(_service(models), models, sent.missed_at)
            if self._stopping() or asked == _MOST_ASKS or (asked > 1 and not was_down):
                break
            sent.reuse()
            try:
                second = self.send(key, run, reply, models=models, group=group, again=True)
            except CellNotLaunched:
                break
            if reply(second.result) in _NOT_TRIED:
                break
            sent = second
            if sent.missed_at is None:
                break
        return sent.result

    def finish(self, *, stalled: bool = False, never_asked: Iterable[str] = ()) -> list[str]:
        """The packages with a cell without an answer, or the error that stops the job. Call it when all cells are through.

        ``stalled``: the stage ended because nothing finished any more. The packages that it didn't get to then count as
        open too; ``never_asked`` names those this gate has not seen.
        """
        with self._state:
            self._raise_failure()
            # By package, because one without its first answer has not asked for the rest yet.
            shares = {area: sum(cells.values()) / len(cells) for area, cells in self._missing.items()}
            missing = sorted(area for area, share in shares.items() if share)
            if missing and stalled:
                shares.update(dict.fromkeys(self._never_asked.union(never_asked), 1.0))
            if missing:
                require_answers(sum(map(bool, shares.values())), sum(shares.values()) / len(shares), self._ratio)
            return missing

    def _until_up(self, service: _Service, models: tuple[Model, ...], since: float) -> bool:
        self._raise_failure()
        try:
            return service.wait_until_up(since, lambda: self._health.answered(models), self._wait, self._stopping)
        except ProviderOutageError as exc:
            with self._state:
                self._failure = self._failure or exc
                self._state.notify_all()
            raise
        except BaseException:
            self._broken = True
            raise

    def _stopping(self) -> bool:
        return self._broken or self._failure is not None or self._cancelled()

    def _raise_failure(self) -> None:
        if self._failure is not None:
            raise ProviderOutageError(*self._failure.args)

    @contextmanager
    def _sending(self, area: str) -> Iterator[None]:
        self._raise_failure()
        with self._state:
            self._active += 1
        try:
            yield
        except CellNotLaunched:
            with self._state:
                self._never_asked.add(area)
            raise
        except BaseException as exc:
            # The step fails now, so the waiting cells must not hold it up or ask again.
            self._broken = self._broken or not isinstance(exc, Exception) or is_system_fault(exc)
            raise
        finally:
            with self._state:
                self._active -= 1
                self._quiet_since = time.monotonic()
                self._state.notify_all()

    def _first_round_over(self) -> bool:
        """Wait until nothing is being asked any more, once for the whole step. False if it was cancelled."""
        with self._state, idle_worker():
            while self._first_round:
                self._raise_failure()
                if self._stopping():
                    return False
                left = QUIET_SECONDS - (time.monotonic() - self._quiet_since)
                if self._active or left > 0:
                    self._state.wait(_POLL_SECONDS if self._active else min(_POLL_SECONDS, left))
                    safety.check_running()
                else:
                    self._first_round = False
                    self._state.notify_all()
        return True
