"""What recorded calls of real functions say about the descriptions that decisions rest on.

The comparison of a model with its C++ code calls the real functions outside the model and checks
each answer against the description. The search for an input that breaks a statement does the same.
A description that such a call contradicts is wrong, wherever it is used. So a contradiction counts for
every decision whose contract says the same about that function, in every contract of the run, and until
the description changes. Then the function runs that input again, and nothing is refuted with the new text until
its calls were checked against it.

What a call can contradict is the Lean text of a description, not its English words. Two assumptions
about the same function with the same Lean text are the same description here.
"""
from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field, replace
import hashlib
from typing import Any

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
#: How many inputs a text names.
_NAMED = 20
#: What ends a contradiction whose input was not kept. A library describes its functions for every contract.
ENDS_WITHOUT_INPUT = ("Only a change of the function's code ends this, or a new contract if the description is not "
                      "from a library")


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
    """A contradiction with the contract in whose comparison the call was made.

    ``outdated`` says that the call broke an earlier text, and counts here because its input was not kept."""

    contract_id: str
    found: Contradiction
    outdated: bool = False


@dataclass(frozen=True, slots=True)
class OpenInput:
    """A call that broke an earlier text of a description, while nothing shows that the text now allows it.

    ``blocks`` is False if the code can't make that call any more, so that it says nothing about the program."""

    assumption_id: str
    contract_id: str
    found: Contradiction
    why: str
    blocks: bool


@dataclass(slots=True)
class DescriptionRecord:
    """Everything that recorded calls say about one description.

    ``missing`` has the contract and function of each comparison that ran but whose tests of it are gone.
    A contradiction may have been lost with them. Without any entry no compared function calls it.
    ``unchecked`` has the clauses that no checked call of any comparison could contradict, and is None when that is
    not known. ``open`` has the calls that broke an earlier text and that nobody could check against this one.
    """

    assumption_id: str
    contradictions: list[FoundContradiction] = field(default_factory=list)
    checked: int = 0
    undecided: int = 0
    not_run: list[str] = field(default_factory=list)
    missing: list[tuple[str, str]] = field(default_factory=list)
    unchecked: tuple[str, ...] | None = None
    open: list[OpenInput] = field(default_factory=list)


def input_sha256(case: str) -> str:
    return hashlib.sha256(case.encode()).hexdigest()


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


def open_inputs(parts: Iterable[ComparedPart], earlier: Iterable[DescriptionTests]) -> dict[str, list[OpenInput]]:
    """The calls of ``earlier`` that broke a text which the contracts have corrected since, by the digest of the new
    text, without those that this round checked against it.

    A real call broke the old text, so without that check the correction can be just as wrong."""
    rows = tuple(parts)
    texts = [checkable_descriptions(part.contract, part.manifest) for part in rows]
    documents: dict[tuple[str, str], list[DescriptionTests]] = {}
    for tests in (item for part in rows for item in part.documents):
        if tests.basis is not None:
            documents.setdefault((tests.basis.description_sha256, tests.basis.function_id), []).append(tests)
    found: dict[str, dict[tuple[str, str, Contradiction], OpenInput]] = {}
    for tests in earlier:
        for part, described in zip(rows, texts, strict=True) if tests.contradictions else ():
            for name, digest in rewritten(tests, part.contract, described).items():
                if not replaces(tests, part.contract, described[name]):
                    continue
                basis = tests.basis
                assert basis is not None
                for item in tests.contradictions:
                    key = (name, basis.contract_id, item)
                    if key in found.get(digest, {}):
                        continue
                    answer = _open(item, basis.code_sha256, name, rows, documents.get((digest, item.function_id), ()))
                    if answer is not None:
                        found.setdefault(digest, {})[key] = OpenInput(name, basis.contract_id, item, *answer)
    return {digest: sorted(items.values(), key=lambda row: (
        row.assumption_id, row.contract_id, row.found.function_id, row.found.case or "", row.found.call,
        row.found.clause, row.found.seen)) for digest, items in sorted(found.items())}


def _open(item: Contradiction, code_sha256: str | None, name: str, parts: Collection[ComparedPart],
          documents: Collection[DescriptionTests]) -> tuple[str, bool] | None:
    """Why nothing shows whether the new text allows the call, and whether that stands against the text. None if
    something does. ``documents`` has the tests of the new text in the same function."""
    modeled = [part.manifest for part in parts
               if (row := part.manifest.function(item.function_id)) is not None and row.modeled]
    if item.case is None:
        codes = {digest for part in parts if (record := part.records.get(item.function_id)) is not None
                 if (digest := _code(record)) is not None}
        if code_sha256 is not None and codes and code_sha256 not in codes:
            return "the input was too long to be kept, and the function's code has changed since", False
        return ("the input was too long to be kept, so the call counts against the new text as well. "
                + ENDS_WITHOUT_INPUT), True
    digest, whys = input_sha256(item.case), []
    for tests in documents:
        again = next((row for row in tests.repeated if row.input_sha256 == digest), None)
        if again is None:
            whys.append((tests.not_run or "the input did not run again", True))
        elif again.problem is None:
            return None
        else:
            now = tests.basis.code_sha256 if tests.basis is not None else None
            changed = code_sha256 is not None and now is not None and now != code_sha256
            whys.append((again.problem, not (again.no_call and changed)))
    if whys:
        return min(whys, key=lambda row: (not row[1], row[0]))
    if any(needed(manifest, item.function_id, (name,)) for manifest in modeled):
        return "the tests of the function are missing", True
    return "the function no longer calls it" if modeled else "no compared model has the function", False


def _code(record: FunctionCorrespondence) -> str | None:
    return next((row.sha256 for row in record.depends_on if row.kind is DependencyKind.FUNCTION_CLOSURE), None)


def told(rows: Iterable[OpenInput]) -> list[tuple[str, str]]:
    """What there is to say about them, one text for all inputs of a function that are open for the same reason. Each
    comes with the assumption that it is about, and those that stand against the description come first."""
    groups: dict[tuple[bool, str, str, str], set[str]] = {}
    for row in rows:
        groups.setdefault((not row.blocks, row.assumption_id, row.found.function_id, row.why), set()).add(
            "" if row.found.case is None else input_sha256(row.found.case)[:12])
    texts = []
    for (harmless, name, function_id, why), digests in sorted(groups.items()):
        named = sorted(digests - {""})
        more = f" and {len(named) - _NAMED} more" if len(named) > _NAMED else ""
        inputs = f"inputs {', '.join(named[:_NAMED])}{more}: " if named else ""
        until = ("" if harmless or not named else
                 ". Nothing is refuted with this description until a later comparison has checked them")
        text = (f"calls of {function_id} broke an earlier text of {name}, and nothing shows whether the text in its "
                f"place allows them: {inputs}")
        texts.append((name, f"{text}{why[:1900 - len(text)]}{until}"))
    return texts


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
    has the tests of earlier rounds. Only their contradictions count. One that broke a text which was corrected since
    counts against the new text if its input is gone, and is open there until the input ran again.
    """
    rows, found, before = tuple(parts), {}, tuple(earlier)
    current = [row for part in rows for row in part.documents if row.basis is not None]

    def of(basis: DescriptionBasis, assumption_id: str) -> DescriptionRecord:
        return found.setdefault(basis.description_sha256, DescriptionRecord(assumption_id))

    seen: dict[tuple[Any, ...], tuple[DescriptionTests, Contradiction]] = {}
    for tests in sorted((*current, *still_counting(before, current)), key=lambda row: row.ref.sha256):
        for item in tests.contradictions:
            # Without its input, what was seen has to tell one call from another.
            seen.setdefault((tests.basis.description_sha256, tests.basis.contract_id, item.function_id, item.case or "",
                             item.call, item.clause, item.seen if item.case is None else ""), (tests, item))
    for _, (tests, item) in sorted(seen.items(), key=lambda row: row[0]):
        of(tests.basis, tests.assumption.id).contradictions.append(FoundContradiction(tests.basis.contract_id, item))
    for digest, items in open_inputs(rows, before).items():
        for row in items:
            if row.blocks:
                record = found.setdefault(digest, DescriptionRecord(row.assumption_id))
                if row.found.case is None:
                    record.contradictions.append(FoundContradiction(row.contract_id, row.found, outdated=True))
                else:
                    record.open.append(row)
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
