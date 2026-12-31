"""Comparisons that do as they are told, for the small target of the determination examples."""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from appsec_review.jobs.job_lean_correspondence.correspond import Budget, ComponentRound, ComponentUpdate
from appsec_review.jobs.job_lean_correspondence.shared import Names, Origin, SharedComparisons
from appsec_review.lean.compare.record import Harness
from appsec_review.lean.compare.run import Comparison, ControlResult
from appsec_review.lean.determination.bundle import CorrespondencePart
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.identity import OutsideSource
from appsec_review.lean.determination.model import DescriptionTests, ModelDisagreement, ModelFunction, ModelManifest
from appsec_review.lean.extract.library import Key
from tests.unit.lean_determination.examples import Target, sha, tool

HARNESS = Harness(tool("clang", "18"), OutsideSource("build-image", sha("image")), cases=100, seed=7, controls=4)
UNIT = "src/packet.cpp"


def compared(symbol: str, **changes: Any) -> Comparison:
    """A comparison in which everything went well."""
    good = Comparison(
        (UNIT, symbol), seed=7, cases=100, values=100, covered=3, regions=4, lines_missed=[12],
        controls=[ControlResult("flipped sign", True, True), ControlResult("no wrap", False, False)],
        transcript=f"{symbol}\n", transcript_sha256=sha(f"{symbol}\n"), seconds=1.0,
        arguments=("clang++", "-O1"), binaries={"address": sha("binary")}, externals={})
    return replace(good, **changes)


DISAGREED = {"values": 99, "mismatches": [("0", "the model says 1 and the code says 2")], "mismatch_count": 1}
UNNOTICED = {"controls": [ControlResult("flipped sign", True, True), ControlResult("no check", False, True)]}


@dataclass
class Clock:
    now: float = 0.0

    def __call__(self) -> float:
        return self.now


@dataclass
class Fake:
    """``plan`` gives, for a function, the changes to a good comparison, an exception, or None for no answer."""

    plan: Mapping[str, Any] = field(default_factory=dict)
    clock: Clock = field(default_factory=Clock)
    keys: Mapping[str, Exception] = field(default_factory=dict)
    seconds: float = 10.0
    calls: list[tuple[str, ...]] = field(default_factory=list)
    #: The saved inputs that had to run again, by function, for each comparison that got some.
    again: list[dict[str, tuple[str, ...]]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    #: What was kept for each comparison, by digest.
    transcripts: dict[str, str] = field(default_factory=dict)

    def key(self, row: ModelFunction) -> Key:
        if row.linkage_name in self.keys:
            raise self.keys[row.linkage_name]
        return UNIT, row.linkage_name

    def compare(self, unit: str, symbols: Sequence[str], again: Mapping[str, Sequence[str]]) -> list[Comparison]:
        self.calls.append(tuple(symbols))
        self.again += [{name: tuple(texts) for name, texts in again.items()}] if again else []
        self.clock.now += self.seconds
        planned = {name: self.plan.get(name, {}) for name in symbols}
        for what in planned.values():
            if isinstance(what, Exception):
                raise what
        return [compared(name, **what) for name, what in planned.items() if what is not None]


def ids_of(manifest: ModelManifest) -> dict[Key, str]:
    return {(UNIT, row.linkage_name): row.function_id for row in manifest.functions if row.modeled}


def state_of(target: Target) -> DecisionState:
    return replace(target.state, correspondences={}, native_environment_sha256=HARNESS.sha256)


def saved(target: Target, done: ComponentRound) -> CorrespondencePart:
    return CorrespondencePart(f"round-{target.name}", target.contract, target.graph.inventory,
                              tuple(done.records.values()), (), tuple(done.described.values()))


def run(target: Target, fake: Fake, previous: CorrespondencePart | None = None, *, total: int = 1000,
        size: int = 6, start: Callable[[], Fake] | None = None,
        earlier: Sequence[ModelDisagreement] = (), broken: Sequence[DescriptionTests] = ()) -> ComponentRound:
    budget = Budget(total, total, size, fake.clock)
    update = update_of(target, fake, previous, start=start, earlier=earlier, broken=broken)
    update.compare(budget)
    return update.finish(budget)


def update_of(target: Target, fake: Fake, previous: CorrespondencePart | None = None, *,
              start: Callable[[], Fake] | None = None, shared: SharedComparisons | None = None,
              names: Names = lambda _: (), harness: Harness = HARNESS,
              earlier: Sequence[ModelDisagreement] = (), broken: Sequence[DescriptionTests] = ()) -> ComponentUpdate:
    state = replace(state_of(target), native_environment_sha256=harness.sha256)
    view = (shared or SharedComparisons()).for_contract(
        Origin(target.contract.contract_id, target.name), state, harness, lambda: names)
    return ComponentUpdate(state, harness, start or (lambda: fake), previous, view,
                           lambda sha256, text: fake.transcripts.__setitem__(sha256, text),
                           lambda: ids_of(target.manifest), earlier, broken)
