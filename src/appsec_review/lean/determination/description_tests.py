"""What recorded calls of real functions say about the descriptions that decisions rest on.

The comparison of a model with its C++ code calls the real functions outside the model and checks
each answer against the description. The search for an input that breaks a statement does the same.
A description that such a call contradicts is wrong, wherever it is used. So a contradiction counts for
every decision whose contract says the same about that function, in every contract of the run, and until
the description changes.

What a call can contradict is the Lean text of a description, not its English words. Two assumptions
about the same function with the same Lean text are the same description here.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace

from appsec_review.storage.atomic import canonical_json_sha256

from ._fields import plain
from .component import ComponentContract, ExternalAssumption, elsewhere_of
from .libraries import without_type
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


def description_sha256(assumption: ExternalAssumption, contract: ComponentContract) -> str:
    """The digest of what a real call can contradict: which function, and what the Lean text says about it.

    For a call that changes memory elsewhere, that includes what the contract says about this memory.
    The ending of the ID stays out. It tells two compiled types of one function apart, and which of them has none
    depends on the order of the code. A contradiction so counts for every type that has the same text.
    """
    text = assumption.lean_expr
    table = elsewhere_of(assumption, {row.assumption_id: row for row in contract.assumptions})
    return canonical_json_sha256([without_type(assumption.assumption_id), text and " ".join(text.split()),
                                  assumption.ends_by_exception, *([plain(table.elsewhere)] if table is not None else [])])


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


def basis_of(assumption: ExternalAssumption, contract: ComponentContract,
             record: FunctionCorrespondence) -> DescriptionBasis:
    """What a later round needs to tell whether these tests still count."""
    digests = {row.kind: row.sha256 for row in record.depends_on}
    return DescriptionBasis(description_sha256(assumption, contract), contract.contract_id, record.function_id,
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
    ``unchecked`` has the clauses that no checked call of any comparison could contradict, and is None when that is
    not known.
    """

    assumption_id: str
    contradictions: list[FoundContradiction] = field(default_factory=list)
    checked: int = 0
    undecided: int = 0
    not_run: list[str] = field(default_factory=list)
    missing: list[tuple[str, str]] = field(default_factory=list)
    unchecked: tuple[str, ...] | None = None


def rewritten(tests: DescriptionTests, contract: ComponentContract,
              described: Mapping[str, ExternalAssumption]) -> dict[str, str]:
    """The digests of what ``contract`` says now in place of the text that ``tests`` are about, by assumption ID.

    Empty while the text is the same, and if the contract says nothing about that function."""
    if tests.basis is None:
        return {}
    name = tests.assumption.id
    names = [name] if name in described else [row for row in described if without_type(row) == without_type(name)]
    digests = {row: description_sha256(described[row], contract) for row in names}
    return {} if tests.basis.description_sha256 in digests.values() else digests


def replaces(tests: DescriptionTests, contract: ComponentContract, assumption: ExternalAssumption) -> bool:
    """Whether another text of ``assumption`` is a new version of the one in ``tests``. Two contracts can also
    describe one function differently from the start."""
    return assumption.library is not None or tests.basis is not None and tests.basis.contract_id == contract.contract_id


def _not_repeatable(rows: Iterable[ComparedPart],
                    earlier: Iterable[DescriptionTests]) -> dict[str, list[tuple[str, FoundContradiction]]]:
    """The contradictions of an earlier text whose input was not kept, by the digest of the text that replaced it.

    Nothing can show whether the new text allows that call, so they count against it as well."""
    known = [row for row in earlier if any(item.case is None for item in row.contradictions)]
    found: dict[str, dict[tuple[str, Contradiction], tuple[str, FoundContradiction]]] = {}
    for part in rows if known else ():
        described = checkable_descriptions(part.contract, part.manifest)
        for tests in known:
            for name, digest in rewritten(tests, part.contract, described).items():
                if replaces(tests, part.contract, described[name]):
                    contract_id = tests.basis.contract_id  # type: ignore[union-attr]
                    found.setdefault(digest, {}).update({(contract_id, item): (name, FoundContradiction(contract_id, item))
                                                         for item in tests.contradictions if item.case is None})
    return {digest: list(items.values()) for digest, items in found.items()}


def still_counting(earlier: Iterable[DescriptionTests],
                   current: Iterable[DescriptionTests]) -> tuple[DescriptionTests, ...]:
    """The tests of earlier rounds with a contradiction, without those that are among the tests of this round.

    Nothing that passes later ends a contradiction. The tests don't say which calls they checked, so the call that
    contradicted the description may not have been made again, or may not have been decided.
    """
    known = {row.ref for row in current}
    return tuple({row.ref: row for row in earlier if row.contradictions and row.basis is not None
                  and row.ref not in known}.values())


def index_tests(parts: Iterable[ComparedPart],
                earlier: Iterable[DescriptionTests] = ()) -> dict[str, DescriptionRecord]:
    """What is known about each description, by ``description_sha256``.

    ``parts`` has every contract of this run, because a contradiction counts in all of them. ``earlier``
    has the tests of earlier rounds. Only their contradictions count, and one whose input is gone also counts against
    the text that replaced the one it broke.
    """
    rows, found = tuple(parts), {}
    current = [row for part in rows for row in part.documents if row.basis is not None]

    def of(basis: DescriptionBasis, assumption_id: str) -> DescriptionRecord:
        return found.setdefault(basis.description_sha256, DescriptionRecord(assumption_id))

    seen, counting = {}, still_counting(earlier, current)
    for tests in sorted((*current, *counting), key=lambda row: row.ref.sha256):
        for item in tests.contradictions:
            # Without its input, what was seen has to tell one call from another.
            seen.setdefault((tests.basis.description_sha256, tests.basis.contract_id, item.function_id, item.case or "",
                             item.call, item.clause, item.seen if item.case is None else ""), (tests, item))
    for _, (tests, item) in sorted(seen.items(), key=lambda row: row[0]):
        of(tests.basis, tests.assumption.id).contradictions.append(FoundContradiction(tests.basis.contract_id, item))
    for digest, items in sorted(_not_repeatable(rows, counting).items()):
        for name, item in items:
            found.setdefault(digest, DescriptionRecord(name)).contradictions.append(item)
    reasons: dict[str, set[str]] = {}
    unchecked: dict[str, list[tuple[str, ...] | None]] = {}
    for tests in current:
        record = of(tests.basis, tests.assumption.id)
        record.checked += tests.checked
        record.undecided += tests.undecided
        if tests.not_run is not None:
            reasons.setdefault(tests.basis.description_sha256, set()).add(tests.not_run)
        if tests.checked:
            unchecked.setdefault(tests.basis.description_sha256, []).append(tests.unchecked)
    for key, texts in reasons.items():
        found[key].not_run = sorted(texts)[:_REASONS]
    for key, lists in unchecked.items():
        told = [{*row} for row in lists if row is not None]
        left = set.intersection(*told) if told else None
        # A comparison that didn't record them may have checked more, but no less than nothing is left.
        found[key].unchecked = None if left is None or left and len(told) < len(lists) else tuple(sorted(left))
    for part in rows:
        described = checkable_descriptions(part.contract, part.manifest)
        known = {row.tests_id: row for row in part.documents if row.basis is not None}
        for function_id, compared in sorted(part.records.items()):
            for name in needed(part.manifest, function_id, described):
                fact, tests = described[name], known.get(tests_id(name, compared))
                basis = basis_of(fact, part.contract, compared)
                if tests is None or tests.basis != basis or tests.assumption.sha256 != fact.content_sha256:
                    of(basis, name).missing.append((part.contract.contract_id, function_id))
    return found


def and_found(known: Mapping[str, DescriptionRecord], later: Iterable[DescriptionTests]) -> dict[str, DescriptionRecord]:
    """What is known about each description after more calls of this run. ``known`` stays as it is."""
    found = dict(known)
    for tests in later:
        if tests.basis is None:
            continue
        key = tests.basis.description_sha256
        before = found.get(key) or DescriptionRecord(tests.assumption.id)
        found[key] = replace(
            before, checked=before.checked + tests.checked, undecided=before.undecided + tests.undecided,
            contradictions=[*before.contradictions,
                            *(FoundContradiction(tests.basis.contract_id, item) for item in tests.contradictions)])
    return found
