"""What recorded calls say about the descriptions of functions outside the model.

There is one document for each description and each modeled function whose code can reach a call that
the description is about. It belongs to one correspondence record: when the function changes and later
changes back, the document of the version in between must not speak for the record that is used again.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from appsec_review.lean.compare.record import GENERATOR, Harness
from appsec_review.lean.compare.run import Comparison
from appsec_review.lean.determination.component import ExternalAssumption
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.expressions import ExpressionError
from appsec_review.lean.determination.identity import Cost, DocumentRef
from appsec_review.lean.determination.library_module import described_libraries
from appsec_review.lean.determination.model import (
    Contradiction,
    DescriptionTests,
    FunctionCorrespondence,
    NativeBuild,
    assumption_index,
)
from appsec_review.lean.determination.outside import PREFIX, Outside, Signature, ends_program
from appsec_review.lean.determination.render import code_behind
from appsec_review.lean.extract.inventory import digest, printable

#: How the reason begins when another round can still check the calls.
LATER = "not checked in this round: "
#: The longest input a contradiction holds. The transcript has every input.
LONGEST_CASE = 10_000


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
    known = assumption_index(state.contract, state.manifest)
    libraries = {row.words.library_id for row in described_libraries(state.contract.libraries)}
    variables = tuple({row.name: row for function in state.manifest.functions for row in function.variables}.values())
    out = {}
    for generated in state.manifest.generated_assumptions:
        name = generated.assumption_id
        fact = known[name]
        if not name.startswith(PREFIX) or ends_program(generated.statement) or fact.lean_expr is None:
            continue
        if fact.library is not None and fact.library.library_id in libraries:
            out[name] = Described(fact, None, "it uses words of its library, whose own answers are not recorded")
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


def needed(state: DecisionState, function_id: str, rows: Mapping[str, Described]) -> tuple[str, ...]:
    """The descriptions of calls that a function or anything it calls can make."""
    return tuple(sorted({name for row in state.manifest.closure(function_id) for name in row.assumption_ids
                         if name in rows}))


def tests_id(assumption_id: str, record: FunctionCorrespondence) -> str:
    return "tests:" + digest(assumption_id, record.correspondence_id)


def not_run(state: DecisionState, row: Described, record: FunctionCorrespondence, why: str,
            cost: Cost = Cost()) -> DescriptionTests:
    return DescriptionTests(
        tests_id(row.assumption.assumption_id, record), state.manifest.snapshot, row.ref, None, None, None, 0, 0, (),
        printable(why), None, cost)


def from_comparison(state: DecisionState, harness: Harness, row: Described, record: FunctionCorrespondence,
                    result: Comparison, cost: Cost = Cost()) -> DescriptionTests:
    """What the calls recorded in one comparison say about one description."""
    checks = result.described.get(row.assumption.assumption_id)
    why = row.why or result.reason or (checks.not_run if checks else "the comparison did not report on it")
    if checks is None or why:
        return not_run(state, row, record, why, cost)
    return DescriptionTests(
        tests_id(row.assumption.assumption_id, record), state.manifest.snapshot, row.ref,
        NativeBuild(harness.compiler, result.arguments, harness.image.name, result.binaries["address"]),
        GENERATOR, result.seed, checks.checked, checks.not_covered,
        tuple(Contradiction(record.function_id, _case(found.case), found.call, found.clause, printable(found.seen))
              for found in checks.contradictions),
        None, result.transcript_sha256, cost, sum(checks.undecided.values()))


def _case(text: str) -> str:
    return printable(text, LONGEST_CASE) if len(text) <= LONGEST_CASE else f"case {text.split()[0]} of the transcript"


def still_stands(state: DecisionState, row: Described, record: FunctionCorrespondence,
                 saved: Mapping[str, DescriptionTests]) -> DescriptionTests | None:
    """The document for a kept record, or None if the function has to be compared again to get one.

    A missing document doesn't mean that the calls fit: a saved round has only the documents of its own records,
    while a record can come from an earlier one.
    """
    if row.why:
        return not_run(state, row, record, row.why)
    old = saved.get(tests_id(row.assumption.assumption_id, record))
    if old is not None and old.assumption == row.ref and not (old.not_run or "").startswith(LATER):
        return old
    if record.tested is None:
        return not_run(state, row, record, record.reason or "the function was not compared")
    return None
