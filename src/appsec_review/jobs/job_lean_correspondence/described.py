"""What recorded calls say about the descriptions of functions outside the model.

There is one document for each description and each modeled function whose code can reach a call that
the description is about. It belongs to one correspondence record: when the function changes and later
changes back, the document of the version in between must not speak for the record that is used again.
"""
from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from types import MappingProxyType

from appsec_review.lean.compare.record import GENERATOR, Harness
from appsec_review.lean.compare.run import Comparison
from appsec_review.lean.determination.component import ComponentContract, ExternalAssumption
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.description_tests import (
    basis_of,
    checkable_descriptions,
    description_sha256,
    needed,
    tests_id,
)
from appsec_review.lean.determination.expressions import ExpressionError
from appsec_review.lean.determination.identity import Cost, DocumentRef
from appsec_review.lean.determination.libraries import changes_elsewhere, without_type
from appsec_review.lean.determination.library_module import described_libraries
from appsec_review.lean.determination.model import (
    Contradiction,
    DescriptionTests,
    FunctionCorrespondence,
    NativeBuild,
    RepeatedInput,
    kept_case,
)
from appsec_review.lean.determination.outside import Outside, Signature
from appsec_review.lean.determination.render import code_behind
from appsec_review.lean.extract.inventory import printable

#: How the reason begins when another round can still check the calls.
LATER = "not checked in this round: "
#: The reason when the comparison ran and could have checked the calls.
NEVER_CALLED = "no compared input called it"


@dataclass(frozen=True)
class Described:
    """A description of a function outside the model. ``why`` says why its calls can't be checked."""

    assumption: ExternalAssumption
    outside: Outside | None
    why: str = ""

    @property
    def ref(self) -> DocumentRef:
        return DocumentRef(self.assumption.assumption_id, self.assumption.content_sha256)


def descriptions(state: DecisionState) -> dict[str, Described]:
    """Every assumption that says in Lean what a function outside the model does, by ID."""
    described = checkable_descriptions(state.contract, state.manifest)
    libraries = {row.words.library_id for row in described_libraries(state.contract.libraries)}
    variables = state.manifest.variables
    out = {}
    for generated in state.manifest.generated_assumptions:
        name = generated.assumption_id
        fact = described.get(name)
        if fact is None:
            continue
        if fact.library is not None and fact.library.library_id in libraries:
            out[name] = Described(fact, None, "it uses words of its library, whose own answers are not recorded")
            continue
        if changes_elsewhere(fact.lean_expr):
            out[name] = Described(fact, None, "it changes memory that depends on the function whose call leads to it, and "
                                              "the recorded calls don't have that function's parameters")
            continue
        callers = tuple(sorted({row.qualified_name for row in state.manifest.functions if name in row.assumption_ids}))
        try:
            outside = Outside.read(name, Signature.read(generated.statement), callers, str(fact.lean_expr), variables,
                                   code_behind(generated, variables, state.manifest), state.manifest.function_names)
        except ExpressionError as e:
            out[name] = Described(fact, None, f"it can't be read: {e}")
        else:
            out[name] = Described(fact, outside.with_errno())
    return out


def readable(rows: Iterable[Described]) -> tuple[list[Outside], frozenset[str]]:
    """The descriptions a comparison can check, and the IDs of those that say nothing about calls that throw."""
    found = [row for row in rows if row.outside is not None]
    return ([row.outside for row in found if row.outside is not None],
            frozenset(row.assumption.assumption_id for row in found if row.assumption.ends_by_exception))


def not_run(state: DecisionState, row: Described, record: FunctionCorrespondence, why: str,
            cost: Cost = Cost(), repeated: tuple[RepeatedInput, ...] = ()) -> DescriptionTests:
    return DescriptionTests(
        tests_id(row.assumption.assumption_id, record), state.manifest.snapshot, row.ref, None, None, None, 0, 0, (),
        printable(why), None, cost, basis=basis_of(row.assumption, state.contract, record), repeated=repeated)


def from_comparison(state: DecisionState, harness: Harness, row: Described, record: FunctionCorrespondence,
                    result: Comparison, cost: Cost = Cost(),
                    repeated: Sequence[RepeatedInput] = ()) -> DescriptionTests:
    """What the calls recorded in one comparison say about one description.

    ``repeated`` has the answers to the inputs that broke an earlier text."""
    checks = result.described.get(row.assumption.assumption_id)
    why = row.why or result.reason or (checks.not_run if checks else "the comparison did not report on it")
    if checks and not (why or checks.checked or checks.not_covered or checks.undecided):
        why = NEVER_CALLED
    if checks is None or why:
        return not_run(state, row, record, why, cost, tuple(
            _printable(one) if one.problem and why == NEVER_CALLED else RepeatedInput(one.input_sha256, printable(why))
            for one in repeated))
    return DescriptionTests(
        tests_id(row.assumption.assumption_id, record), state.manifest.snapshot, row.ref,
        NativeBuild(harness.compiler, result.arguments, harness.image.name, result.binaries["address"]),
        GENERATOR, result.seed, checks.checked, checks.not_covered,
        tuple(Contradiction(record.function_id, kept_case(found.case), found.call, found.clause, printable(found.seen))
              for found in checks.contradictions),
        None, result.transcript_sha256, cost, sum(checks.undecided.values()),
        basis_of(row.assumption, state.contract, record), checks.unchecked,
        tuple(_printable(one) for one in repeated))


def _printable(one: RepeatedInput) -> RepeatedInput:
    return replace(one, problem=one.problem and printable(one.problem))


def outdated_answers(state: DecisionState, record: FunctionCorrespondence, rows: Mapping[str, Described],
                     saved: Mapping[str, DescriptionTests]) -> tuple[str, ...]:
    """The descriptions that answers in ``record`` were chosen from and that may say something else now.

    Such answers only show that the function was compared with what the old text allows. Recorded answers came from
    the real function, so they are as good under any text. Several descriptions can be about one function, and an
    answer had to fit each that covers the call. So one that was added or removed counts as changed too.
    """
    used = {name for row in (record.tested.replaced if record.tested else ()) if row.chosen
            for name in (row.assumption_id, *row.assumption_ids) if name}
    about = {without_type(name) for name in used}
    now = {name: description_sha256(rows[name].assumption, state.contract)
           for name in needed(state.manifest, record.function_id, rows) if without_type(name) in about}
    then = {}
    for old in saved.values():
        name = old.assumption.id
        if without_type(name) in about and old.tests_id == tests_id(name, record):
            then[name] = old.basis and old.basis.description_sha256
    return tuple(sorted(name for name in used | now.keys() | then.keys()
                        if now.get(name) is None or now[name] != then.get(name)))


def still_stands(state: DecisionState, row: Described, record: FunctionCorrespondence,
                 saved: Mapping[str, DescriptionTests], repeated: Collection[str] = ()) -> DescriptionTests | None:
    """The document for a kept record, or None if the function has to be compared again to get one.

    A missing document doesn't mean that the calls fit: a saved round has only the documents of its own records,
    while a record can come from an earlier one. And a function that could not be compared may only have lacked this
    very description. A document has to say what it is about, because a later round needs that to tell which
    description a contradiction counts against. ``repeated`` are the digests of the inputs that broke an earlier text.
    A document that doesn't know them all says nothing about those calls.
    """
    if row.why:
        return not_run(state, row, record, row.why)
    old = saved.get(tests_id(row.assumption.assumption_id, record))
    if (old is not None and old.assumption == row.ref and not (old.not_run or "").startswith(LATER)
            and old.basis == basis_of(row.assumption, state.contract, record)
            and {*repeated} <= {again.input_sha256 for again in old.repeated}):
        return old
    return None
