"""Inputs on which the compiled code was seen to do something that the model of it does not do.

The comparison of a function runs inputs of its own and can miss such a case. A search for a
counterexample then finds it by accident. The model is wrong there, whatever the search was about. The
function that was run can be right and one that it calls wrong, so all that ran for the input count, in
every contract that models them. No refutation may rest on one of them.

New code or a new model does not end this, because nobody has run the input with it. It ends when a
comparison has run the input again, with a new model or a new test program, and both agree. After a change
of the code the same input can lead to other values further on. An agreement then shows nothing about a
function whose own code is unchanged, also if the translator is another one. An open result that no tried run
of the model matched also ends with the model, which may then settle it in another way.

A function can come back under another name: a static one is named after a file that contains it, and a
lambda or a class in a function after its position. So one with the same symbol or the same code counts as
the same while the recorded one is not there unchanged.

An agreement on the code as recorded is remembered, because later code may lead the input elsewhere. It showed
that the models which ran were right for the input. So each of them stays cleared while its own text is the
same and the present comparison of the input runs it and agrees.
"""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace

from appsec_review.storage.atomic import canonical_json_sha256

from ._fields import Fields
from .identity import DocumentRef, read_ref
from .inventory import CallGraph
from .model import (
    CASE_LIMIT,
    MODEL_LIST_LIMIT,
    FunctionCorrespondence,
    ModelDisagreement,
    ModelFunction,
    ModelManifest,
    RanFunction,
    Rechecked,
)
from .vocabulary import DependencyKind, DisagreementKind

#: The subject under which a comparison names its test program.
NATIVE_HARNESS = "native-harness"
_SEEN_LIMIT = 4000
_SHOWN = 600
_START_OVER = "a run that continues no earlier round leaves it out"
#: A symbol with a number that depends on the position: ``$_0``, the lambda ``UlvE0_``, the unnamed type ``Ut0_`` or
#: the class ``Z5parseiE4Step_0`` in a function. The first of the last three has none.
_NUMBERED = re.compile(r"\$_\d|Ul.*?E\d*_|Ut\d*_|(?:[^\d_]|\w_)Z.*E")
#: These numbers. The length in front of ``$_0`` and other digits after ``_`` go with them, which only makes more alike.
_NUMBER = re.compile(r"\d+(\$_)\d+|(E|Ut)\d+(?=_)|__\d+_|_\d")


def model_disagreement(kind: DisagreementKind, function_id: str, manifest: ModelManifest, graph: CallGraph, *,
                       test_sha256: str, seen: str, claim: DocumentRef | None = None, case: str | None = None,
                       log_sha256: str | None = None, ran: Iterable[str] | None = None) -> ModelDisagreement:
    """The record of one input that was tried on a modeled function.

    ``claim`` is set when the search for it found the difference, and left out by a comparison.
    ``test_sha256`` is the test program, as the comparisons name it. Without the input, because nobody has
    it or it is too large, no later comparison can run it again. ``ran`` are the modeled functions that ran
    for it. If nobody knows them, all that the function can reach count.
    """
    row = manifest.function(function_id)
    code = graph.digest(DependencyKind.FUNCTION_CLOSURE, row.key) if row is not None else None
    if row is None or row.model_sha256 is None or code is None:
        raise ValueError(f"function {function_id} has no model or no code to disagree about")
    others = manifest.closure(function_id) if ran is None else [manifest.function(name) for name in sorted(set(ran))]
    if None in others:
        raise ValueError(f"a function that ran for {function_id} is not in its model")
    functions = tuple(
        RanFunction(item.function_id, item.linkage_name, item.unit, _body(graph, item.key) or "", item.model_sha256)
        for item in (row, *(item for item in others if item is not None and item.function_id != function_id))
        if item.model_sha256 is not None)
    name = canonical_json_sha256([kind.value, manifest.contract.id, function_id, code, row.model_sha256, test_sha256,
                                  claim.sha256 if claim is not None else None, seen if case is None else case])
    return ModelDisagreement(f"disagreement:{name}", manifest.snapshot, kind, manifest.contract.id, code, test_sha256,
                             functions, ran is not None, claim,
                             case if case is not None and len(case) <= CASE_LIMIT else None, seen[:_SEEN_LIMIT],
                             log_sha256)


def _body(graph: CallGraph, key: str) -> str | None:
    row = graph.rows.get(key)
    return row.representation_sha256 if row is not None else None


def _stem(symbol: str) -> str:
    """A symbol without the numbers that lambdas, unnamed types and classes in functions get from their position."""
    return _NUMBER.sub(lambda found: found[1] or found[2] or "", symbol)


def _is(recorded: RanFunction, row: ModelFunction, graph: CallGraph) -> bool:
    """Whether this is the recorded function, or may be it after a change of its name or code."""
    if recorded.key == row.key:
        return True
    if _NUMBERED.search(recorded.linkage_name) and _stem(recorded.linkage_name) == _stem(row.linkage_name):
        return True  # Another one can have the recorded number now, and even the same code around it.
    if _body(graph, recorded.key) == recorded.body_sha256:
        return False
    return recorded.linkage_name == row.linkage_name or recorded.body_sha256 == _body(graph, row.key)


def _is_or_copies(recorded: RanFunction, row: ModelFunction, graph: CallGraph) -> bool:
    """The same with copies of it. A copy does the same, so its model is as wrong."""
    return recorded.body_sha256 == _body(graph, row.key) or _is(recorded, row, graph)


def _is_first(item: ModelDisagreement, row: ModelFunction, graph: CallGraph) -> bool:
    """The same for the function that was run."""
    return _is_or_copies(item.functions[0], row, graph)


def _test_program(record: FunctionCorrespondence) -> str | None:
    return next((row.sha256 for row in record.depends_on
                 if row.kind is DependencyKind.ENVIRONMENT and row.subject == NATIVE_HARNESS), None)


def to_run_again(row: ModelFunction, graph: CallGraph, items: Iterable[ModelDisagreement], test_sha256: str,
                 record: FunctionCorrespondence | None = None) -> tuple[ModelDisagreement, ...]:
    """Those whose input a comparison of this function has to run now.

    ``record`` is an earlier comparison that could be kept. What it already answers for the same model and
    test program is left out. Several can have the same input, and each needs its own answer.
    """
    same = (row.model_sha256, test_sha256)
    done = {again.disagreement for again in record.tested.rechecked} if (
        record is not None and record.tested is not None
        and (record.model_sha256, _test_program(record)) == same) else set()
    # A digest covers the whole input, so it is made only for the function's own disagreements.
    return tuple(item for item in items if item.case is not None and (item.model_sha256, item.test_sha256) != same
                 and _is_first(item, row, graph) and item.ref.sha256 not in done)


@dataclass(frozen=True, slots=True)
class ModeledPart:
    """The models of one contract with the comparisons of them that count now."""

    manifest: ModelManifest
    graph: CallGraph
    correspondences: Iterable[FunctionCorrespondence]


def _meaning(row: ModelFunction, part: ModeledPart) -> object | None:
    """Equal only for functions whose models do the same under different names. None if that isn't certain."""
    called = [other.model_sha256 for other in part.manifest.closure(row.function_id) if other is not row]
    code = part.graph.rows.get(row.key)
    if code is None or row.variables or None in called:
        return None  # Two files can have different variables with one name.
    # The code has only numbers for its types, so equal code can use other offsets.
    return (code.representation_sha256, code.types_sha256, code.build_sha256, frozenset(called), row.assumption_ids,
            part.manifest.translator.sha256, part.manifest.support_library.sha256)


def _is_new(item: ModelDisagreement, row: ModelFunction, part: ModeledPart) -> bool:
    """Whether the function itself has new code and a new model since then.

    A new model alone can come from a change in what it calls, or from an edit of the translator that has
    nothing to do with the mistake.
    """
    return (row.model_sha256 not in {ran.model_sha256 for ran in item.functions}
            and _body(part.graph, row.key) not in {ran.body_sha256 for ran in item.functions})


@dataclass(frozen=True, slots=True)
class OwnModel:
    """A modeled function with the digest of its own text, without that of what it calls."""

    key: str
    model_text_sha256: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> OwnModel:
        read = Fields(raw, where)
        result = cls(read.text("key", 5000), read.sha256("model_text_sha256"))
        read.done()
        return result

    @classmethod
    def of(cls, row: ModelFunction) -> OwnModel | None:
        return cls(row.key, row.model_text_sha256) if row.model_text_sha256 is not None else None


@dataclass(frozen=True, slots=True)
class Clearance:
    """An agreement that ended a disagreement on the code as recorded, kept for rounds with other code.

    ``record`` is the comparison in round ``round_id`` that ran the input again, with the test program
    ``test_sha256``. ``functions`` are those that it lists as having run for the input.
    """

    disagreement: str
    round_id: str
    record: DocumentRef
    test_sha256: str
    functions: tuple[OwnModel, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> Clearance:
        read = Fields(raw, where)
        result = cls(read.sha256("disagreement"), read.identifier("round_id"), read_ref(read, "record"),
                     read.sha256("test_sha256"),
                     read.items("functions", OwnModel.from_mapping, limit=MODEL_LIST_LIMIT, minimum=1))
        read.done()
        return result

    @property
    def says(self) -> tuple[str, str, frozenset[OwnModel]]:
        """What later rounds use of it. The rest only tells where it comes from."""
        return self.disagreement, self.test_sha256, frozenset(self.functions)

    def covers(self, row: ModelFunction, first_test: str, present_test: str | None) -> bool:
        """Whether it speaks for the present model of a function.

        If another test program than the ``first_test`` made the input agree, nobody has seen what a third
        one does on that code.
        """
        return OwnModel.of(row) in self.functions and self.test_sha256 in (first_test, present_test)


@dataclass(frozen=True, slots=True)
class _Answer:
    """What a present comparison says about the input of an earlier disagreement."""

    item: ModelDisagreement
    part: ModeledPart
    row: ModelFunction
    record: FunctionCorrespondence
    again: Rechecked

    @property
    def same_code(self) -> bool:
        return self.item.code_sha256 == self.part.graph.digest(DependencyKind.FUNCTION_CLOSURE, self.row.key)


def _answers(known: Mapping[str, ModelDisagreement], parts: Iterable[ModeledPart]) -> Iterator[_Answer]:
    """Only those that count: from a comparison of the present model, and of another one than the recorded."""
    for part in parts:
        for record in part.correspondences:
            row = part.manifest.function(record.function_id)
            if row is None or record.tested is None or None in (row.model_sha256, record.model_sha256) or (
                    row.model_sha256 != record.model_sha256):
                continue
            for again in record.tested.rechecked:
                item = known.get(again.disagreement)
                if item is not None and _is_first(item, row, part.graph) and (
                        item.model_sha256, item.test_sha256) != (record.model_sha256, _test_program(record)):
                    yield _Answer(item, part, row, record, again)


def clearances(items: Iterable[ModelDisagreement], part: ModeledPart, round_id: str) -> tuple[Clearance, ...]:
    """What the comparisons of one contract leave for later rounds with other code. ``items`` are the earlier ones."""
    found = []
    for answer in _answers({row.ref.sha256: row for row in items}, (part,)):
        item, record, test = answer.item, answer.record, _test_program(answer.record)
        compared = {row.sha256 for row in record.depends_on
                    if row.kind is DependencyKind.FUNCTION_CLOSURE and row.subject == answer.row.key}
        # Without the list nobody knows which of the models were right, only that together they were.
        if (answer.again.problem is None and answer.again.functions and test is not None and answer.same_code
                and compared == {item.code_sha256}):
            rows = [part.manifest.function(name) for name in sorted(set(answer.again.functions))]
            if own := tuple(sorted({text for row in rows if row is not None and (text := OwnModel.of(row))},
                                   key=lambda text: text.key)):
                found.append(Clearance(item.ref.sha256, round_id, record.ref, test, own))
    return tuple(sorted(found, key=lambda row: (row.disagreement, row.record.sha256)))


@dataclass(frozen=True, slots=True)
class Unfound:
    """A disagreement about functions that no build has any more. ``instead`` may be the same ones, renamed."""

    item: ModelDisagreement
    gone: tuple[RanFunction, ...]
    instead: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class KnownDisagreements:
    """All recorded disagreements, with what the present comparisons say about them.

    ``agreed`` has pairs of a disagreement and a model that is no longer held back by it, with the comparison
    that ended it, which is one of an earlier round if a ``Clearance`` was needed. ``unfit`` says
    why an input could not be run again, by disagreement. ``answered`` are those whose input agreed for some
    function. ``once_ended`` has the pairs of a disagreement and a function key that an earlier round had
    ended. Use ``of`` unless there are no earlier ones.
    """

    items: tuple[ModelDisagreement, ...] = ()
    agreed: Mapping[tuple[str, str], DocumentRef] = field(default_factory=dict)
    unfit: Mapping[str, str] = field(default_factory=dict)
    answered: frozenset[str] = frozenset()
    once_ended: frozenset[tuple[str, str]] = frozenset()
    _by_name: dict[str, list[tuple[ModelDisagreement, RanFunction]]] = field(init=False, repr=False, compare=False)
    _by_body: dict[str, list[tuple[ModelDisagreement, RanFunction]]] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        names, bodies = defaultdict(list), defaultdict(list)
        for item in self.items:
            for row in item.functions:
                names[_stem(row.linkage_name)].append((item, row))
                bodies[row.body_sha256].append((item, row))
        object.__setattr__(self, "_by_name", dict(names))
        object.__setattr__(self, "_by_body", dict(bodies))

    @classmethod
    def of(cls, items: Iterable[ModelDisagreement], parts: Iterable[ModeledPart],
           remembered: Iterable[Clearance] = ()) -> KnownDisagreements:
        """``parts`` are all contracts of the run, because equal models can be in several.

        ``remembered`` are the clearances of the earlier rounds, not those of this one.
        """
        known, everyone = {row.ref.sha256: row for row in items}, tuple(parts)
        earlier: dict[str, list[Clearance]] = defaultdict(list)
        for clearance in remembered:
            earlier[clearance.disagreement].append(clearance)
        cleared: list[tuple[str, ModelFunction, ModeledPart, DocumentRef, bool]] = []
        unfit: dict[str, str] = {}
        answered: set[str] = set()
        for answer in _answers(known, everyone):
            item, part, row, again = answer.item, answer.part, answer.row, answer.again
            if again.problem is not None:
                unfit[again.disagreement] = again.problem
                continue
            answered.add(again.disagreement)
            ran, same_code = {row.function_id, *(again.functions or ())}, answer.same_code
            if not _is(item.functions[0], row, part.graph):
                ran = {row.function_id}  # Only a copy, whose model may never have been wrong.
            elif same_code and (again.functions is None or item.test_sha256 == _test_program(answer.record)):
                # The same code runs the same functions for the same input, so all that ran then ran again.
                # Another test program can read the input differently, so a list of what ran goes first.
                ran |= {other.function_id for other in part.manifest.closure(row.function_id)}
            for other in part.manifest.functions:
                if other.function_id not in ran or other.model_sha256 is None:
                    continue
                if same_code or _is_new(item, other, part):
                    cleared.append((again.disagreement, other, part, answer.record.ref, True))
                else:
                    cleared += [(again.disagreement, other, part, row.record, False)
                                for row in earlier[again.disagreement]
                                if row.covers(other, item.test_sha256, _test_program(answer.record))]
        # The input can't be run for a copy of a function that was only called, so both end together.
        copies: dict[str | None, list[tuple[ModelFunction, ModeledPart]]] = defaultdict(list)
        for part in everyone if cleared else ():
            for row in part.manifest.functions:
                if row.model_sha256 is not None:
                    copies[_body(part.graph, row.key)].append((row, part))
        meanings: dict[tuple[int, str], object | None] = {}

        def meaning(row: ModelFunction, part: ModeledPart) -> object | None:
            place = id(part), row.function_id
            if place not in meanings:
                meanings[place] = _meaning(row, part)
            return meanings[place]

        # A comparison of this round is named before an earlier one, and otherwise the choice only has to be fixed.
        agreed: dict[tuple[str, str], DocumentRef] = {}
        for digest, ended, part, ref, _ in sorted(cleared, key=lambda row: (not row[4], row[3].sha256)):
            agreed.setdefault((digest, str(ended.model_sha256)), ref)
        for digest, ended, part, ref, _ in sorted(cleared, key=lambda row: (not row[4], row[3].sha256)):
            for row, there in copies[_body(part.graph, ended.key)]:
                if (row.model_sha256 != ended.model_sha256 and not _is_first(known[digest], row, there.graph)
                        and meaning(ended, part) is not None and meaning(row, there) == meaning(ended, part)):
                    agreed.setdefault((digest, str(row.model_sha256)), ref)
        return cls(tuple(known.values()), agreed, unfit, frozenset(answered), frozenset(
            (digest, own.key) for digest, rows in earlier.items() for row in rows for own in row.functions))

    def and_new(self, items: Iterable[ModelDisagreement]) -> KnownDisagreements:
        """With those that this run has found since. No comparison knows them yet."""
        return replace(self, items=tuple({row.ref: row for row in (*self.items, *items)}.values()))

    def against(self, row: ModelFunction | None, graph: CallGraph) -> tuple[ModelDisagreement, ...]:
        """Those that stand against the present model of a function. ``graph`` has the code of its contract."""
        return tuple(item for item in self._about(row, graph)
                     if row is not None and (item.ref.sha256, str(row.model_sha256)) not in self.agreed)

    def ended(self, row: ModelFunction | None, graph: CallGraph) -> tuple[tuple[str, DocumentRef], ...]:
        """Those that no longer do, each with the comparison that ended it."""
        found = ((item.ref.sha256, self.agreed.get((item.ref.sha256, str(row.model_sha256))))
                 for item in self._about(row, graph) if row is not None)
        return tuple(sorted((digest, ref) for digest, ref in found if ref is not None))

    def _about(self, row: ModelFunction | None, graph: CallGraph) -> tuple[ModelDisagreement, ...]:
        if row is None or row.model_sha256 is None:
            return ()
        body, found = _body(graph, row.key), {}
        for item, recorded in (*self._by_name.get(_stem(row.linkage_name), ()), *self._by_body.get(body or "", ())):
            if _is_or_copies(recorded, row, graph) and (
                    item.kind is DisagreementKind.DIFFERS or recorded.model_sha256 == row.model_sha256):
                found[item.ref] = item
        return tuple(found.values())

    def explain(self, item: ModelDisagreement, row: ModelFunction, graph: CallGraph) -> str:
        """Why this one stands against the model of the function, and what would end that."""
        name, digest, open_result = row.function_id, item.ref.sha256, item.kind is DisagreementKind.NO_MATCHING_RUN
        first, copied = _is_first(item, row, graph), ""
        did = ("what none of the tried runs of its model did, where the language leaves the result open" if open_result
               else "something else than its model")
        if first:
            then = f" (then {item.function_id})" if item.function_id != name else ""
            text = f"the compiled code of {name}{then} did {did}"
        else:
            if not any(_is(ran, row, graph) for ran in item.functions):
                copied = next(ran.linkage_name for ran in item.functions if ran.body_sha256 == _body(graph, row.key))
            text = (f"{copied or name} {'ran' if item.traced else 'can have run'} for an input on which the compiled code "
                    f"of {item.function_id} did {did}. Nobody knows which of the functions that ran has the wrong model"
                    + (f", and {name} has the same code as {copied}" if copied else ""))
        text += (f". The search for claim {item.claim.id}" if item.claim is not None
                 else f". The comparison of {item.function_id}") + f" found it: {item.seen[:_SHOWN]}"
        if item.case is None:
            end = f"The input was not kept, so no comparison can run it again. Only {_START_OVER}"
        elif digest in self.unfit:
            end = f"The input can't be run with the present code: {self.unfit[digest][:_SHOWN]}. Then only {_START_OVER}"
        elif digest not in self.answered:
            end = "This counts until a comparison has run the input again and both agree"
        elif first and not _is(item.functions[0], row, graph):
            end = f"The input agrees now, but {name} still has the same code as {item.function_id}, whose model was wrong"
        elif first:
            end = (f"The input agrees now, but either with another model of {name}, or some code has changed and the "
                   f"code or the model of {name} is as recorded")
        elif copied:
            end = f"The input agrees now, but nothing shows that this also holds for the model of {name}"
        else:
            end = (f"The input agrees now, but nothing shows that {name} still runs for it, or some code has changed "
                   f"and the code or the model of {name} is as recorded")
        if digest in self.answered and (digest, row.key) in self.once_ended:
            end += (f". An earlier round had ended this for {name}, but since then its model text, the support "
                    "library or the test program has changed")
        if item.case is not None and digest not in self.unfit:
            both = "both agree" if first else f"{copied or name} runs for this input and both agree"
            fixed = "" if first and not _is(item.functions[0], row, graph) else (
                " or, while no code changes, a corrected translator, support library or test program, each")
            end += (f". What can end it is new code of {name} itself{fixed} with a comparison in which {both}. "
                    f"Otherwise only {_START_OVER}")
        return f"{text}. {end}{f'. A new model of {name} also ends this' if open_result else ''}"

    def unfound(self, builds: Iterable[CallGraph], parts: Iterable[ModeledPart]) -> tuple[Unfound, ...]:
        """Those about functions that no build has any more, as long as no comparison has run the input again."""
        present = {key for graph in builds for key in graph.rows}
        everyone, rows = tuple(parts), []
        for item in self.items:
            if item.kind is not DisagreementKind.DIFFERS:
                continue
            gone, instead = [], set()
            for recorded in item.functions:
                if recorded.key in present:
                    continue
                found = {(row.function_id, str(row.model_sha256)) for part in everyone for row in part.manifest.functions
                         if row.modeled and _is(recorded, row, part.graph)}
                if not found or any((item.ref.sha256, model) not in self.agreed for _, model in found):
                    gone.append(recorded)
                    instead |= {name for name, _ in found}
            if gone:
                rows.append(Unfound(item, tuple(gone), tuple(sorted(instead))))
        return tuple(rows)
