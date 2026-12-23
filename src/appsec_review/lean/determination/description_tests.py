"""What recorded calls of real functions say about the descriptions that decisions rest on.

The comparison of a model with its C++ code calls the real functions outside the model and checks
each answer against the description. A description that such a call contradicts is wrong, wherever it
is used. So a contradiction counts for every decision whose contract says the same about that function,
in every contract of the run, and until the description changes.

What a call can contradict is the Lean text of a description, not its English words. Two assumptions
about the same function with the same Lean text are the same description here.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from appsec_review.storage.atomic import canonical_json_sha256

from .component import ComponentContract, ExternalAssumption
from .model import (
    Contradiction,
    DescriptionBasis,
    DescriptionTests,
    FunctionCorrespondence,
    ModelManifest,
    assumption_index,
)
from .outside import PREFIX, ends_program
from .vocabulary import DependencyKind

#: The most reasons a record keeps for calls that were not checked.
_REASONS = 20


def description_sha256(assumption: ExternalAssumption) -> str:
    """The digest of what a real call can contradict."""
    return canonical_json_sha256([assumption.assumption_id, assumption.lean_expr, assumption.ends_by_exception])


def checkable_descriptions(contract: ComponentContract, manifest: ModelManifest) -> dict[str, ExternalAssumption]:
    """Every assumption that says in Lean what a function outside the model does, by ID."""
    known = assumption_index(contract, manifest)
    return {name: known[name] for row in manifest.generated_assumptions
            if (name := row.assumption_id).startswith(PREFIX) and not ends_program(row.statement)
            and known[name].lean_expr is not None}


def needed(manifest: ModelManifest, function_id: str, described: Iterable[str]) -> tuple[str, ...]:
    """The descriptions of calls that a function or anything it calls can make."""
    names = frozenset(described)
    return tuple(sorted({name for row in manifest.closure(function_id) for name in row.assumption_ids
                         if name in names}))


def tests_id(assumption_id: str, record: FunctionCorrespondence) -> str:
    """Names the tests of one description in one comparison. Two contracts can compare the same function."""
    return "tests:" + canonical_json_sha256([assumption_id, record.correspondence_id])


def basis_of(assumption: ExternalAssumption, contract_id: str, record: FunctionCorrespondence) -> DescriptionBasis:
    """What a later round needs to tell whether these tests still count."""
    digests = {row.kind: row.sha256 for row in record.depends_on}
    return DescriptionBasis(description_sha256(assumption), contract_id, record.function_id,
                            digests.get(DependencyKind.FUNCTION_CLOSURE), digests.get(DependencyKind.ENVIRONMENT))


@dataclass(frozen=True, slots=True)
class ComparedPart:
    """What the comparison of one contract published in this run."""

    contract: ComponentContract
    manifest: ModelManifest
    records: Mapping[str, FunctionCorrespondence]
    documents: tuple[DescriptionTests, ...]


@dataclass(frozen=True, slots=True)
class FoundContradiction:
    """A contradiction with the contract in whose comparison the call was made."""

    contract_id: str
    found: Contradiction


@dataclass(slots=True)
class DescriptionRecord:
    """Everything that recorded calls say about one description.

    ``missing`` has the contract and function of each comparison that ran but whose tests of it are gone.
    A contradiction may have been lost with them. Without any entry no compared function calls it.
    """

    assumption_id: str
    contradictions: list[FoundContradiction] = field(default_factory=list)
    checked: int = 0
    undecided: int = 0
    not_run: list[str] = field(default_factory=list)
    missing: list[tuple[str, str]] = field(default_factory=list)


def cleared(old: DescriptionTests, now: DescriptionTests) -> bool:
    """Whether a newer comparison shows that an old contradiction came from the comparison itself.

    It has to be the same code with the same inputs in another test environment, with no fewer calls
    checked. If the function changed, the call may only no longer happen in it.
    """
    before, after = old.basis, now.basis
    return (before is not None and after is not None and now.passed and now.checked >= old.checked
            and None not in (before.code_sha256, before.environment_sha256, after.environment_sha256)
            and (before.description_sha256, before.contract_id, before.function_id, before.code_sha256)
            == (after.description_sha256, after.contract_id, after.function_id, after.code_sha256)
            and before.environment_sha256 != after.environment_sha256
            and (old.generator, old.seed) == (now.generator, now.seed))


def still_counting(earlier: Iterable[DescriptionTests],
                   current: Iterable[DescriptionTests]) -> tuple[DescriptionTests, ...]:
    """The tests of earlier rounds with a contradiction that no test of this round repeats or clears.

    ``current`` has to be the tests of all contracts of this round.
    """
    now: dict[str, list[DescriptionTests]] = {}
    for row in current:
        if row.basis is not None:
            now.setdefault(row.basis.description_sha256, []).append(row)
    known = {row.ref for rows in now.values() for row in rows}
    return tuple({row.ref: row for row in earlier if row.contradictions and row.basis is not None
                  and row.ref not in known
                  and not any(cleared(row, new) for new in now.get(row.basis.description_sha256, ()))}.values())


def index_tests(parts: Iterable[ComparedPart],
                earlier: Iterable[DescriptionTests] = ()) -> dict[str, DescriptionRecord]:
    """What is known about each description, by ``description_sha256``.

    ``parts`` has every contract of this run, because a contradiction counts in all of them. ``earlier``
    has the tests of earlier rounds. Only their contradictions count.
    """
    rows, found = tuple(parts), {}
    current = [row for part in rows for row in part.documents if row.basis is not None]

    def of(basis: DescriptionBasis, assumption_id: str) -> DescriptionRecord:
        return found.setdefault(basis.description_sha256, DescriptionRecord(assumption_id))

    seen = {}
    for tests in sorted((*current, *still_counting(earlier, current)), key=lambda row: row.ref.sha256):
        for item in tests.contradictions:
            seen.setdefault((tests.basis.description_sha256, tests.basis.contract_id, item.function_id, item.case,
                             item.call, item.clause), (tests, item))
    for _, (tests, item) in sorted(seen.items(), key=lambda row: row[0]):
        of(tests.basis, tests.assumption.id).contradictions.append(FoundContradiction(tests.basis.contract_id, item))
    reasons: dict[str, set[str]] = {}
    for tests in current:
        record = of(tests.basis, tests.assumption.id)
        record.checked += tests.checked
        record.undecided += tests.undecided
        if tests.not_run is not None:
            reasons.setdefault(tests.basis.description_sha256, set()).add(tests.not_run)
    for key, texts in reasons.items():
        found[key].not_run = sorted(texts)[:_REASONS]
    for part in rows:
        described = checkable_descriptions(part.contract, part.manifest)
        known = {row.tests_id: row for row in part.documents if row.basis is not None}
        for function_id, compared in sorted(part.records.items()):
            for name in needed(part.manifest, function_id, described):
                fact, tests = described[name], known.get(tests_id(name, compared))
                basis = basis_of(fact, part.contract.contract_id, compared)
                if tests is None or tests.basis != basis or tests.assumption.sha256 != fact.content_sha256:
                    of(basis, name).missing.append((part.contract.contract_id, function_id))
    return found
