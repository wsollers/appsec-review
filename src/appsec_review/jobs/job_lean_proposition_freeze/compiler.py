"""Check that statements compile. Nothing here searches for a proof or a counterexample."""
from __future__ import annotations

import threading
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from appsec_review.lean.asking import printable
from appsec_review.lean.determination.identity import Cost
from appsec_review.lean.determination.proposition import LeanStatement
from appsec_review.lean.determination.vocabulary import UndecidedReason
from appsec_review.lean.extract.library import LeanBuild, LeanBuildError
from appsec_review.lean.runner import LeanCommandOutcome


@dataclass(frozen=True, slots=True)
class Failure:
    """``rejected`` means that Lean read the module and refused it. Otherwise the compiler did not finish."""

    rejected: bool
    reason: UndecidedReason
    explanation: str


@dataclass(frozen=True, slots=True)
class Compiled:
    failure: Failure | None
    milliseconds: int
    outcomes: tuple[LeanCommandOutcome, ...]

    @property
    def cost(self) -> Cost:
        return Cost(wall_ms=self.milliseconds, container_ms=self.milliseconds, cost_microusd=0)


class _Watched:
    """A container runner that remembers what it ran and for how long, without the wait for its turn."""

    def __init__(self, runner: Any) -> None:
        self._runner = runner
        self.tool_id: str = runner.tool_id
        self.milliseconds = 0
        self.outcomes: list[LeanCommandOutcome] = []

    def lean_flags(self) -> Any:
        return self._runner.lean_flags()

    def execute(self, *args: Any, **kwargs: Any) -> LeanCommandOutcome:
        started = time.monotonic_ns()
        try:
            outcome = self._runner.execute(*args, **kwargs)
        finally:
            self.milliseconds += max(1, (time.monotonic_ns() - started) // 1_000_000)
        self.outcomes.append(outcome)
        return outcome


class Compiler:
    """The model of one component and the statements about it, compiled one command at a time."""

    def __init__(self, runner: Any, folder: Path, modules: Mapping[str, str]) -> None:
        self._runner, self._folder, self._modules = _Watched(runner), folder, dict(modules)
        self._build: LeanBuild | None = None
        self._failed: dict[str, Failure] = {}
        self._lock = threading.Lock()

    def failure(self, name: str) -> Failure | None:
        return self._failed.get(name)

    def prepare(self, names: Iterable[str]) -> Compiled:
        """Compile model modules. ``failure`` tells which of them cannot be used."""
        with self._lock:
            return self._compile([row for row in dict.fromkeys(names) if row not in self._failed])

    def check(self, statement: LeanStatement) -> Compiled:
        with self._lock:
            if known := self._failed.get(statement.module):
                return Compiled(known, 0, ())
            self._open().add({statement.module: statement.source})
            return self._compile([statement.module])

    def _open(self) -> LeanBuild:
        if self._build is None:
            self._build = LeanBuild(self._runner, self._folder)  # type: ignore[arg-type]
            self._build.add(self._modules)
        return self._build

    def _compile(self, names: list[str]) -> Compiled:
        if not names:
            return Compiled(None, 0, ())
        build, runner = self._open(), self._runner
        before, seen = runner.milliseconds, len(runner.outcomes)
        try:
            rejected = build.compile(names)
            stopped = None
        except LeanBuildError as error:
            rejected = {}
            limit = bool(runner.outcomes[seen:]) and runner.outcomes[-1].status in ("timeout", "oom")
            stopped = Failure(False, UndecidedReason.RESOURCE_LIMIT if limit else UndecidedReason.TOOL_FAILURE,
                              printable(f"the Lean compiler did not finish: {error}"))
        self._failed.update({name: Failure(True, UndecidedReason.TOOL_FAILURE, printable(text))
                             for name, text in rejected.items()})
        if stopped is not None:
            self._failed.update({name: stopped for name in names if not build.ready(name)})
        return Compiled(next((self._failed[name] for name in names if name in self._failed), None),
                        runner.milliseconds - before, tuple(runner.outcomes[seen:]))
