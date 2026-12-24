"""Bring the correspondence records of one component up to date.

A record is kept, unmodified, while nothing it depends on has changed. The other modeled functions
are compared with the native code in small groups of one compiled unit. A group that fails is split
and tried again, so a function that breaks the comparison does not take the others with it. When the
time is used up, the functions not reached get a record that says so. A comparison that this run made for
another contract is used again where it would give the same result.

A comparison also shows whether the descriptions of functions outside the model fit what those functions
did. When that is not known for a kept record, its function is compared again. The record stays, unless
the model and the code now disagree, or the function could not be compared before. A record is not kept
if answers in its comparison were chosen from a description that may say something else now.

An input on which the model and the code differed in an earlier round runs again with every new model or test
program, and a record that doesn't know such an input is not kept. Each difference of this run is published
with its input, so that later rounds do the same.
"""
from __future__ import annotations

from collections import Counter, deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field, replace
from functools import cache
import time
from typing import Any, Protocol

from appsec_review.interchange import GapCode, producer_gap
from appsec_review.lean.compare.record import Harness, correspondence, differences, rechecked, reworded
from appsec_review.lean.compare.run import Comparison
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.bundle import CorrespondencePart
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.description_tests import needed, tests_id
from appsec_review.lean.determination.disagreements import to_run_again
from appsec_review.lean.determination.identity import Cost
from appsec_review.lean.determination.model import (
    DescriptionTests,
    FunctionCorrespondence,
    ModelDisagreement,
    ModelFunction,
)
from appsec_review.lean.determination.rounds import RoundItem
from appsec_review.lean.determination.upkeep import UpkeepAction, UpkeepItem, plan_correspondences
from appsec_review.lean.determination.vocabulary import CorrespondenceLevel, Disposition, ItemKind
from appsec_review.lean.extract.inventory import printable
from appsec_review.lean.extract.library import Key

from .broken import Inputs, Replay, broken_inputs, input_sha256, replays
from .described import LATER, Described, descriptions, from_comparison, not_run, outdated_answers, still_stands
from .shared import ContractComparisons, Origin

_GONE = {UpkeepAction.REMOVED: Disposition.RETIRED, UpkeepAction.UNTRACEABLE: Disposition.UNTRACEABLE}


class ModelMismatch(ValueError):
    """The comparison would test another model than the one the manifest names."""


class ImageNotUsable(RuntimeError):
    """A container image is missing or is not the one that has to be used. Every other cause has another type."""


class Comparisons(Protocol):
    """Compares functions of one component."""

    def key(self, row: ModelFunction) -> Key:
        """The compiled unit and linker name of a function, or ``ModelMismatch``."""

    def compare(self, unit: str, symbols: Sequence[str], again: Mapping[str, Sequence[str]]) -> list[Comparison]:
        """``again`` has saved inputs, by function, that have to run besides the usual ones."""

    @property
    def notes(self) -> Sequence[str]:
        """What made the results so far weaker without preventing them."""


@dataclass(frozen=True)
class Budget:
    """When to stop starting comparisons. One that has started runs to its end."""

    deadline: float
    total_seconds: int
    group_size: int
    clock: Callable[[], float] = time.monotonic

    @property
    def used_up(self) -> bool:
        return self.clock() >= self.deadline

    @property
    def not_reached(self) -> str:
        return f"not reached within the {self.total_seconds} s this job may take"


@dataclass
class ComponentRound:
    """The records of one component by function ID, and what happened to each of them."""

    records: dict[str, FunctionCorrespondence] = field(default_factory=dict)
    kept: tuple[str, ...] = ()
    items: tuple[RoundItem, ...] = ()
    #: Functions whose result comes from a comparison that this run made for another contract.
    taken: dict[str, Origin] = field(default_factory=dict)
    #: What made the evidence weaker without preventing a comparison.
    notes: tuple[str, ...] = ()
    #: Functions whose comparison did not run to its end, by function ID, with the reason.
    failed: dict[str, str] = field(default_factory=dict)
    #: Functions the manifest and the comparison have different models of.
    mismatched: dict[str, str] = field(default_factory=dict)
    not_reached: tuple[str, ...] = ()
    #: Functions not compared because an image could not be used, whether at the start or later, with the reason.
    without_image: dict[str, str] = field(default_factory=dict)
    #: Why no comparison could start, although some function needed one.
    blocked: str = ""
    #: Every function with a record that says nothing because its comparison did not end.
    unfinished: tuple[str, ...] = ()
    #: What the calls say about the descriptions of functions outside the model, by the ID of the tests.
    described: dict[str, DescriptionTests] = field(default_factory=dict)
    #: Functions with a kept record whose calls could not be checked against the descriptions.
    unchecked: tuple[str, ...] = ()
    #: Functions whose kept record gave way to a new one, because comparing them again showed a disagreement or was
    #: possible for the first time.
    overturned: tuple[str, ...] = ()
    #: Inputs on which a model and its code differ, by the ID of the record.
    disagreements: dict[str, ModelDisagreement] = field(default_factory=dict)


def _open_inputs(row: ModelFunction, state: DecisionState, harness: Harness, earlier: Sequence[ModelDisagreement],
                 record: FunctionCorrespondence | None = None) -> tuple[ModelDisagreement, ...]:
    """The earlier differences whose input the function has to run now.

    One that has already differed again with this model and this test program is not among them, because it
    would do so every time."""
    asked = to_run_again(row, state.graph, earlier, harness.sha256, record)
    known = {item.case for item in earlier if (item.model_sha256, item.test_sha256) == (row.model_sha256, harness.sha256)
             } if asked else set()
    return tuple(item for item in asked if item.case not in known)


@dataclass
class _Results:
    """Where the outcome of a comparison goes. A kept record with a result gives way only to a disagreement.

    ``keep`` gets each transcript with its digest at once, because together they can be larger than the memory."""

    state: DecisionState
    harness: Harness
    out: ComponentRound
    rows: Mapping[str, Described]
    keep: Callable[[str, str], None]
    #: The earlier differences that each comparison had to run again, by function ID.
    again: Mapping[str, tuple[ModelDisagreement, ...]] = field(default_factory=dict)
    #: The inputs that broke an earlier text of a description, by function and assumption ID.
    broken: Mapping[str, Mapping[str, Inputs]] = field(default_factory=dict)
    #: The function IDs of the manifest by compiled unit and linker name.
    names: Callable[[], Mapping[Key, str]] = dict

    def done(self, name: str, result: Comparison, extra_ms: int = 0,
             ran: Mapping[str, Replay] | None = None) -> None:
        """``extra_ms`` is the time of failed attempts, which the comparison library does not know about. ``ran`` is
        what the transcript says about saved inputs, for a result that came without it.

        Changes nothing if the outcome can't be written, because then only this function may stay without one."""
        out, described = self.out, self.out.described
        overturned = name in out.kept and self._gives_way(name, result)
        names = self.names() if result.repeated or result.differences else {}
        if overturned:
            # The new record has the ID of the old one. What its calls showed takes the place of reasons for not knowing.
            old = {tests_id(item, out.records[name]) for item in needed(self.state.manifest, name, self.rows)}
            described = {k: row for k, row in described.items() if k not in old or row.not_run is None}
        if name in out.kept and not overturned:
            record, spent = out.records[name], round(result.seconds * 1000) + extra_ms
        else:
            again = rechecked(result, self.again.get(name, ()), names)
            record, spent = _timed(correspondence(self.state, name, result, self.harness, again=again), extra_ms), 0
        broken = self.broken.get(name, {})
        if broken and ran is None:
            ran = replays(result.transcript)
        found = [from_comparison(self.state, self.harness, self.rows[item], record, result, cost,
                                 _answers(item, broken.get(item, {}), ran or {}))
                 for item, cost in self._missing(name, record, spent, described)]
        differ = {row.disagreement_id: row for row in differences(self.state, name, result, self.harness, names)}
        _read_back({name: record}, {row.tests_id: row for row in found}, differ)
        if result.transcript:
            self.keep(result.transcript_sha256, result.transcript)
        if overturned:
            out.kept = tuple(row for row in out.kept if row != name)
            out.overturned = (*out.overturned, name)
        out.records[name] = record
        out.described = described | {row.tests_id: row for row in found}
        out.disagreements |= differ

    def _gives_way(self, name: str, result: Comparison) -> bool:
        tested = self.out.records[name].tested
        return not result.reason if tested is None else bool(result.mismatch_count and not tested.disagreed)

    def open(self, name: str, why: str, spent_ms: int = 0) -> bool:
        """The comparison did not end. Returns whether the function has no usable record because of that."""
        out, kept = self.out, name in self.out.kept
        if kept:
            out.unchecked = tuple(sorted({*out.unchecked, name}))
        else:
            out.records[name] = unfinished(self.state, name, self.harness, why, spent_ms)
        record = out.records[name]
        for item, cost in self._missing(name, record, spent_ms if kept else 0, out.described):
            row = not_run(self.state, self.rows[item], record, self.rows[item].why or LATER + why, cost)
            out.described[row.tests_id] = row
        return not kept

    def _missing(self, name: str, record: FunctionCorrespondence, spent_ms: int,
                 described: Mapping[str, DescriptionTests]) -> list[tuple[str, Cost]]:
        """The descriptions without a document in ``described``, each with its share of time that no record counts."""
        found = [item for item in needed(self.state.manifest, name, self.rows) if tests_id(item, record) not in described]
        share = round(spent_ms / max(1, len(found)))
        return [(item, Cost(wall_ms=share, container_ms=share)) for item in found]


def _answers(assumption_id: str, inputs: Inputs, ran: Mapping[str, Replay]) -> dict[str, str | None]:
    """What is wrong with the answer to each input that broke an earlier text of the description, by its digest."""
    answers = {}
    for case, calls in inputs.items():
        answer = ran.get(digest := input_sha256(case))
        answers[digest] = answer.problem(assumption_id, calls) if answer else "the comparison did not report on the input"
    return answers


def _read_back(records: Mapping[str, FunctionCorrespondence], described: Mapping[str, DescriptionTests],
               disagreements: Mapping[str, ModelDisagreement]) -> None:
    """Raise if one of them breaks its format, so that it stops here and not in a later job."""
    for name, record in records.items():
        if FunctionCorrespondence.from_mapping(record.to_dict()) != record:
            raise ValueError(f"the record of {name} does not survive being written")
    for name, tests in described.items():
        if DescriptionTests.from_mapping(tests.to_dict()) != tests:
            raise ValueError(f"the record of {name} does not survive being written")
    for name, difference in disagreements.items():
        if ModelDisagreement.from_mapping(difference.to_dict()) != difference:
            raise ValueError(f"the record of {name} does not survive being written")


@dataclass
class _Group:
    unit: str
    functions: dict[str, str]
    """Function IDs by linker name."""


def _groups(rows: Iterable[tuple[Key, str]], size: int) -> list[_Group]:
    """Groups of one unit each, in the order the first function of each group was named."""
    out: list[_Group] = []
    open_groups: dict[str, _Group] = {}
    for (unit, symbol), name in rows:
        group = open_groups.get(unit)
        if group is None or len(group.functions) >= size:
            group = open_groups[unit] = _Group(unit, {})
            out.append(group)
        group.functions[symbol] = name
    return out


def _halves(group: _Group) -> list[_Group]:
    rows = list(group.functions.items())
    middle = (len(rows) + 1) // 2
    return [_Group(group.unit, dict(part)) for part in (rows[:middle], rows[middle:]) if part]


def _timed(record: FunctionCorrespondence, extra_ms: int) -> FunctionCorrespondence:
    """Add the time of failed attempts, which the comparison library does not know about."""
    if not extra_ms:
        return record
    cost = record.cost
    return replace(record, cost=replace(cost, wall_ms=cost.wall_ms + extra_ms, container_ms=cost.container_ms + extra_ms))


def unfinished(state: DecisionState, name: str, harness: Harness, why: str, spent_ms: int = 0) -> FunctionCorrespondence:
    """A record of a comparison that did not run to its end. It says nothing about the function, and the next round tries again."""
    return _timed(correspondence(state, name, None, harness, why, unfinished=True), spent_ms)


def _order(state: DecisionState, rows: Iterable[ModelFunction]) -> list[ModelFunction]:
    """Each function the contract names, together with everything it calls that is still in ``rows``.

    A claim about a named function needs all of these. The one with the fewest left is always next, so that a
    round that runs out of time leaves as many of them complete as it can. What no named function calls is last.
    """
    left = {row.function_id: row for row in rows}
    named = [row for name in {f.function_id for f in state.contract.functions}
             if (row := state.manifest.function(name)) is not None and row.modeled]
    waiting = {row.key: {called.function_id for called in state.manifest.closure(row.function_id)} & left.keys()
               for row in named}
    out: list[ModelFunction] = []
    while waiting:
        found = waiting.pop(min(waiting, key=lambda key: (len(waiting[key]), key)))
        out += sorted((left.pop(name) for name in found), key=lambda row: row.key)
        for others in waiting.values():
            others -= found
    return [*out, *sorted(left.values(), key=lambda row: row.key)]


def _items(out: ComponentRound, planned: dict[str, UpkeepItem]) -> tuple[RoundItem, ...]:
    """One entry for each function that has a record now or had one in the previous round."""
    rows = []
    for name in sorted(out.records.keys() | planned.keys()):
        record, item = out.records.get(name), planned.get(name)
        if record is not None and item is not None and name in out.kept:
            how, reason, changes = Disposition.REUSED, item.reason, ()
            previous, cost = record.ref, Cost(cost_microusd=0)
        elif record is not None:
            how = Disposition.REGENERATED if item else Disposition.GENERATED
            reason = item.reason if item else "the function had no record"
            if name in out.overturned:
                reason = ("comparing it again showed a disagreement between the model and the code"
                          if record.tested and record.tested.disagreed else "the function could not be compared before")
            changes, previous, cost = (item.changes, item.previous, record.cost) if item else ((), None, record.cost)
        else:
            assert item is not None
            how, reason = _GONE.get(item.action, Disposition.INVALIDATED), item.reason
            changes, previous, cost = item.changes, item.previous, Cost(cost_microusd=0)
        if origin := out.taken.get(name):
            reason += "; its calls were checked with a comparison" if name in out.kept else "; the comparison was"
            reason += (f" made for contract {origin.contract_id} in this run, whose transcript is in "
                       f"{origin.folder}/transcripts")
        rows.append(RoundItem(ItemKind.CORRESPONDENCE, name, how, reason, changes, None, None, previous,
                              record.ref if record else None, cost))
    return tuple(rows)


class ComponentUpdate:
    """Makes a record for every modeled function of the manifest, in one or more passes.

    ``start`` prepares the comparison. It is called only when some function needs one and time is left.
    ``shared`` has what other contracts compared in this run. ``earlier`` are the differences between a model and
    its code that earlier rounds of any contract saw, and ``broken`` their tests with a contradicted description.
    ``names`` is called once there is a difference to write down.
    """

    def __init__(self, state: DecisionState, harness: Harness, start: Callable[[], Comparisons],
                 previous: CorrespondencePart | None, shared: ContractComparisons,
                 keep: Callable[[str, str], None], names: Callable[[], Mapping[Key, str]] = dict,
                 earlier: Sequence[ModelDisagreement] = (), broken: Sequence[DescriptionTests] = ()) -> None:
        if state.native_environment_sha256 != harness.sha256:
            raise ValueError("the decision state names a different native environment")
        self.state, self.start, self.shared = state, start, shared
        self.planned: dict[str, UpkeepItem] = {}
        kept: dict[str, FunctionCorrespondence] = {}
        saved: dict[str, DescriptionTests] = {}
        if previous is not None:
            if previous.contract.contract_id != state.contract.contract_id:
                raise ValueError(f"the previous round is about {previous.contract.contract_id}")
            records = (*previous.correspondences, *previous.kept_correspondences)
            items, kept = plan_correspondences(records, previous.inventory, state)
            self.planned = {item.subject: item for item in items}
            saved = {row.tests_id: row for row in previous.description_tests}
        rows = descriptions(state)
        for name, record in list(kept.items()):
            if outdated := outdated_answers(state, record, rows, saved):
                del kept[name]
                self.planned[name] = replace(
                    self.planned[name], action=UpkeepAction.REDO,
                    reason=f"answers in the comparison were chosen from a description that may say something else now: "
                           f"{', '.join(outdated)}")
            elif reworded(state, record):
                del kept[name]
                self.planned[name] = replace(
                    self.planned[name], action=UpkeepAction.REDO,
                    reason="the source text of the function changed, so the lines in the record may be other ones now")
            elif (row := state.manifest.function(name)) and _open_inputs(row, state, harness, earlier, record):
                del kept[name]
                self.planned[name] = replace(
                    self.planned[name], action=UpkeepAction.REDO,
                    reason="inputs on which the model and the code differed before have to run again")
        self.out = ComponentRound(records=dict(kept), kept=tuple(sorted(kept)))
        self.results = _Results(state, harness, self.out, rows, keep, names=cache(names),
                                broken=broken_inputs(state, rows, broken))
        unknown = _carry_over(self.results, saved)
        #: Functions without a result so far.
        self.left = {row.function_id: row for row in state.manifest.functions
                     if row.modeled and (row.function_id not in kept or row.function_id in unknown)}
        # Also those that a kept record already answers: its function may get a new one.
        self.results.again = {name: asked for name, row in self.left.items()
                              if (asked := _open_inputs(row, state, harness, earlier))}
        #: Why a function has no result although it was tried alone, or its model is another one.
        self.failed: dict[str, str] = {}
        self.mismatched: dict[str, str] = {}
        self.blocked = ""
        self.without_image: dict[str, str] = {}
        #: The time and the reason of failed attempts.
        self.spent: Counter[str] = Counter()
        self.why: dict[str, str] = {}

    def _again(self, name: str) -> tuple[str, ...]:
        """The saved inputs that a comparison of the function has to run."""
        return tuple(dict.fromkeys((
            *(item.case for item in self.results.again.get(name, ()) if item.case is not None),
            *(case for inputs in self.results.broken.get(name, {}).values() for case in inputs))))

    @property
    def waiting(self) -> list[ModelFunction]:
        """The functions to compare, in order. The records of the first ones already count, although a description
        they rest on may be wrong."""
        rows = [row for name, row in self.left.items() if name not in self.failed and name not in self.mismatched]
        return [*_order(self.state, (row for row in rows if row.function_id in self.out.kept)),
                *_order(self.state, (row for row in rows if row.function_id not in self.out.kept))]

    def take_over(self) -> None:
        """Use what other contracts have compared by now, also for functions that failed here."""
        for name, row in list(self.left.items()):
            if name in self.mismatched:
                continue
            try:
                if (made := self.shared.find(row, self._again(name))) is None:
                    continue
                self.results.done(name, made.result, self.spent[name], made.ran)
            except Exception:  # noqa: BLE001 - the function is then compared here, which reports what is wrong
                continue
            self.out.taken[name] = made.origin
            self._settled(name)

    def compare(self, budget: Budget) -> None:
        """Take over what is known, then compare as many of the other functions as there is time for."""
        self.take_over()
        waiting = self.waiting
        if not waiting or self.blocked or budget.used_up:
            # Preparing the comparison takes minutes, and nothing could be compared afterwards.
            return
        try:
            comparisons = self.start()
        except Exception as e:  # noqa: BLE001 - kept records are still good
            self.blocked = f"no comparison could start: {type(e).__name__}: {e}"
            if isinstance(e, ImageNotUsable):
                self.without_image |= {row.function_id: str(e) for row in waiting}
            return
        found = []
        for row in waiting:
            try:
                found.append((comparisons.key(row), row.function_id))
            except ModelMismatch as e:
                self.mismatched[row.function_id] = str(e)
            except Exception as e:  # noqa: BLE001 - one function must not stop the others
                self.failed[row.function_id] = f"{type(e).__name__}: {e}"
        # What failed in a group of an earlier pass is tried alone.
        queue = deque([*_groups((row for row in found if row[1] not in self.why), budget.group_size),
                       *(_Group(unit, {symbol: name}) for (unit, symbol), name in found if name in self.why)])
        while queue and not budget.used_up:
            queue.extend(self._run(comparisons, queue.popleft(), budget.clock))

    def _run(self, comparisons: Comparisons, group: _Group, clock: Callable[[], float]) -> list[_Group]:
        """Compare one group. Returns what has to be tried again."""
        start, failure, image, notes = clock(), "", "", len(comparisons.notes)
        results: dict[str, Comparison] = {}
        inputs = {symbol: asked for symbol, name in group.functions.items() if (asked := self._again(name))}
        try:
            results = {r.key[1]: r for r in comparisons.compare(group.unit, sorted(group.functions), inputs)}
        except Exception as e:  # noqa: BLE001 - whatever went wrong, the other groups must still run
            failure = f"{type(e).__name__}: {e}"
            image = str(e) if isinstance(e, ImageNotUsable) else ""
        share = round((clock() - start) * 1000 / len(group.functions))
        weaker = tuple(comparisons.notes[notes:])
        if weaker and len(group.functions) > 1:
            # The part that is missing may be there for a function that is compared alone.
            results, failure = {}, failure or weaker[-1]
        elif weaker:
            self.out.notes = tuple(dict.fromkeys((*self.out.notes, *weaker)))
        again: dict[str, str] = {}
        for symbol, name in group.functions.items():
            self.without_image.pop(name, None)
            if image:
                self.without_image[name] = image
            why = failure or "the comparison returned nothing for this function"
            if symbol in results:
                try:
                    self.results.done(name, results[symbol], self.spent[name])
                except Exception as e:  # noqa: BLE001
                    why = f"{type(e).__name__}: {e}"
                else:
                    if not weaker:
                        with suppress(Exception):  # Then the others compare it again.
                            self.shared.add(self.left[name], results[symbol], self._again(name))
                    self._settled(name)
                    continue
            self.spent[name] += share
            self.why[name], again[symbol] = why, name
        if len(group.functions) == 1:
            self.failed |= {name: self.why[name] for name in again.values()}
            return []
        if failure:
            return _halves(group)
        return [_Group(group.unit, {symbol: name}) for symbol, name in again.items()]

    def _settled(self, name: str) -> None:
        for rows in (self.left, self.failed, self.without_image):
            rows.pop(name, None)

    def finish(self, budget: Budget) -> ComponentRound:
        """The records, with one that says why for each function without a result."""
        out = self.out
        opened, not_reached = [], []
        for name in self.left:
            into: dict[str, str] | None = None
            why = budget.not_reached
            if name in self.mismatched:
                into = out.mismatched
                reason = why = self.mismatched[name]
            elif name in self.failed:
                into, why = out.failed, self.failed[name]
                reason = f"the comparison did not finish: {why}" if name in self.why else why
            elif self.blocked:
                reason = self.blocked
            else:
                reason = why
                if name in self.why:
                    reason += f"; an earlier attempt together with other functions failed: {self.why[name]}"
            if not self.results.open(name, reason, self.spent[name]):
                continue
            opened.append(name)
            if into is not None:
                into[name] = why
            elif not self.blocked:
                not_reached.append(name)
        out.unfinished, out.not_reached = tuple(sorted(opened)), tuple(sorted(not_reached))
        out.without_image = self.without_image
        out.blocked = self.blocked if self.left.keys() - self.failed.keys() - self.mismatched.keys() else ""
        out.items = _items(out, self.planned)
        _read_back(out.records, out.described, out.disagreements)
        for item in out.items:
            RoundItem.from_mapping(plain(item), "item")
        return out


def _carry_over(results: _Results, saved: Mapping[str, DescriptionTests]) -> set[str]:
    """Keep the documents that still stand. Returns the functions with a kept record that lack one."""
    unknown = set()
    for name in results.out.kept:
        record = results.out.records[name]
        for item in needed(results.state.manifest, name, results.rows):
            asked = [input_sha256(case) for case in results.broken.get(name, {}).get(item, ())]
            if (tests := still_stands(results.state, results.rows[item], record, saved, asked)) is None:
                unknown.add(name)
            else:
                results.out.described[tests.tests_id] = tests
    return unknown


def round_gaps(contract_id: str, out: ComponentRound, unit_id: str) -> list[dict[str, Any]]:
    """What the comparison left open. A disagreement or a contradicted description is a result and not a gap.

    Only an image that could not be used makes a gap retryable: a resume then repeats the whole job and all jobs
    after it."""
    def gap(code: GapCode, reason: str, scope: str, retryable: bool = False) -> dict[str, Any]:
        return producer_gap(code, printable(reason, 2000), unit_id=unit_id, scope_id=scope, retryable=retryable)

    image = out.without_image
    gaps = [gap(GapCode.PRODUCER_FAILED, why, name) for name, why in sorted(out.failed.items()) if name not in image]
    gaps += [gap(GapCode.PROVENANCE_UNAVAILABLE, why, name) for name, why in sorted(out.mismatched.items())]
    unchecked = [name for name in out.unchecked if name not in image]
    not_reached = [name for name in out.not_reached if name not in image]
    if out.blocked:
        blocked = {*out.unfinished, *out.unchecked} - out.failed.keys() - out.mismatched.keys()
        gaps.append(gap(GapCode.PRODUCER_BLOCKED, f"{len(blocked)} functions were not compared: {out.blocked}",
                        contract_id, bool(image)))
    elif image:
        gaps.append(gap(GapCode.PRODUCER_BLOCKED, f"{len(image)} functions were not compared, because an image could "
                        f"not be used: {'; '.join(sorted(set(image.values())))}", contract_id, True))
    if unchecked and not out.blocked:
        gaps.append(gap(GapCode.PRODUCER_REPORTED_GAP, "functions with a kept record whose calls were not checked against "
                        f"the descriptions: {len(unchecked)}; each record of these tests says why", contract_id))
    if not_reached:
        gaps.append(gap(GapCode.TRUNCATED, f"{len(not_reached)} functions were not reached within the time limit",
                        contract_id))
    refused = sum(r.level is CorrespondenceLevel.NONE and r.tested is None and name not in out.unfinished
                  for name, r in out.records.items())
    if refused:
        gaps.append(gap(GapCode.PRODUCER_REPORTED_GAP, f"modeled functions that could not be compared: {refused}; "
                        "each record says why", contract_id))
    about = {row.assumption.id for row in out.described.values()}
    if untested := about - {row.assumption.id for row in out.described.values() if row.checked}:
        gaps.append(gap(GapCode.PRODUCER_REPORTED_GAP, "descriptions of functions outside the model that no comparison "
                        f"could test: {len(untested)} of {len(about)}; each record of these tests says why", contract_id))
    return gaps
