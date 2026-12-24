"""What a run decided about each supplied finding, checked so that no report can lose one.

``LeanDecisions.of`` joins the published run record with the bundle of every contract. It fails when a
finding is missing, listed twice or decided for another text than the one that was read. The report
pages and the marks in the older reports are both made from it.

Nothing here reads files, runs Lean or changes a decision.
"""
from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum

from appsec_review.lean.determination.bundle import RoundBundle, SavedPart, by_ref
from appsec_review.lean.determination.claims import Claim, ClaimSet
from appsec_review.lean.determination.component import ComponentContract, ExternalAssumption
from appsec_review.lean.determination.identity import Cost, DocumentRef
from appsec_review.lean.determination.libraries import BundledLibrary, bundled_library
from appsec_review.lean.determination.model import Package, assumption_index
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.result import AssumptionUse, CheckUse, DeterminationResult, FactUse, UnchangingMember
from appsec_review.lean.determination.rounds import RefutationCount, RoundItem, total_cost
from appsec_review.lean.determination.run_record import RunRecord, SavedRun
from appsec_review.lean.determination.statement_check import StatementCheck
from appsec_review.lean.determination.vocabulary import (
    AssumptionKind,
    AssumptionSupport,
    ClaimGap,
    DependencyKind,
    Guarantor,
    ModelErrorKind,
    Outcome,
    RemainingEffect,
    UndecidedReason,
)

from ..lean_marks import NO_DECISION, FindingMark, LeanMarks, LeanReportError

#: Failures in which code reads, writes or frees memory wrongly. A broken rule of a called function counts,
#: because the record does not say whether that function then touches memory it must not.
MEMORY_ERRORS = frozenset({
    ModelErrorKind.OUT_OF_BOUNDS_READ, ModelErrorKind.OUT_OF_BOUNDS_WRITE, ModelErrorKind.NULL_DEREFERENCE,
    ModelErrorKind.DANGLING_POINTER, ModelErrorKind.INVALID_FREE, ModelErrorKind.UNINITIALIZED_READ,
    ModelErrorKind.CALLEE_PRECONDITION,
})


class Ground(StrEnum):
    """What kind of thing a decision rests on."""

    PROVED = "proved"
    SEARCHED = "searched"
    JUDGED = "judged"
    DESCRIBED = "described"
    LIBRARY = "library"
    OTHER = "other"


@dataclass(frozen=True, slots=True)
class LibraryCopy:
    """The copy of a library that the analysed build uses, as far as the records of the run name it.

    It is a copy in the target's repository (``bundled``), a file of the build image (``file``, with the
    ``package`` that owns it), or code compiled from the headers of an image (``headers``). When none of
    these is set, the records do not say which library it is.
    """

    bundled: BundledLibrary | None = None
    file: str | None = None
    package: Package | None = None
    headers: str | None = None

    @property
    def title(self) -> str:
        if self.bundled:
            return self.bundled.title
        if self.package:
            return f"{self.package.name} {self.package.version}"
        return self.file or (f"Headers of {self.headers}" if self.headers else "Unknown library")


@dataclass(frozen=True, slots=True)
class Reliance:
    """One assumption of a decision, with its text and the names of the callers that were judged.

    ``text`` is null when the record that has it is not part of this run. ``contract_id`` is set when
    the assumption belongs to another contract whose functions keep the same fact. ``documented`` is the
    release whose documentation a library was described from, and ``copies`` is the code that is used. For
    a search of the programs, ``copies`` are the libraries whose uses were left out of the answer.
    """

    ground: Ground
    use: AssumptionUse
    text: ExternalAssumption | None
    callers: tuple[str, ...]
    contract_id: str | None = None
    documented: str | None = None
    copies: tuple[LibraryCopy, ...] = ()

    @property
    def judged(self) -> bool:
        return self.use.support is AssumptionSupport.JUDGED


@dataclass(frozen=True, slots=True)
class CheckAnswerRow:
    """One answer of the independent check, with the record that has the reason and both agents."""

    use: CheckUse
    record: StatementCheck | None
    contract_id: str | None = None


@dataclass(frozen=True, slots=True)
class FindingDecision:
    """A finding with its result and everything that a reader needs to follow it."""

    claim: Claim
    result: DeterminationResult
    contract_id: str | None
    contract: ComponentContract | None
    proposition: FrozenProposition | None
    reliances: tuple[Reliance, ...]
    checks: tuple[CheckAnswerRow, ...]
    withdrawn: DeterminationResult | None
    function_names: Mapping[str, str]

    @property
    def anchor(self) -> str:
        return anchor_of(self.claim.claim_id)

    @property
    def facts(self) -> tuple[tuple[str | None, FactUse], ...]:
        """What had to be proved about objects, with the other contract it was proved in, if any."""
        return tuple((None, row) for row in self.result.facts) + tuple(
            (part.contract.id, row) for part in self.result.shared for row in part.facts)

    @property
    def unchanging(self) -> tuple[tuple[str | None, UnchangingMember], ...]:
        """The functions that these facts need no proof for, in the same form."""
        return tuple((None, row) for row in self.result.unchanging) + tuple(
            (part.contract.id, row) for part in self.result.shared for row in part.unchanging)

    @property
    def limits(self) -> tuple[str, ...]:
        return limits_of(self.result)

    @property
    def source_unconfirmed(self) -> bool:
        """Whether nothing showed that the finding was reported for this version of the source."""
        return ClaimGap.SOURCE_VERSION_NOT_CONFIRMED in self.claim.gaps

    @property
    def programs(self) -> frozenset[str]:
        """The programs that contain the claimed code. Empty when the records do not say."""
        return frozenset(self.result.build.programs if self.result.build else ())

    @property
    def memory_error(self) -> ModelErrorKind | None:
        """The memory error that a confirmation reproduced."""
        shown = self.result.counterexample if self.result.outcome is Outcome.CONFIRMED else None
        return shown.model_error if shown and shown.model_error in MEMORY_ERRORS else None

    def function_name(self, key: str) -> str:
        return self.function_names.get(key, key)

    def resting_on(self, ground: Ground) -> tuple[Reliance, ...]:
        return tuple(row for row in self.reliances if row.ground is ground)


@dataclass(frozen=True, slots=True)
class LeanDecisions:
    """Every finding of a run with its decision, in the order in which the run read them.

    ``ended`` are findings of the run before that this one stopped following, each with its reason.
    ``titles`` has the title of each contract, and ``bundled`` the copies of libraries they name.
    ``inventories`` has the list of compiled functions and missing files of each build profile.
    """

    record: RunRecord
    claims: ClaimSet
    findings: tuple[FindingDecision, ...]
    ended: tuple[RoundItem, ...]
    uncovered_cost: Cost
    titles: Mapping[str, str]
    bundled: tuple[BundledLibrary, ...]
    inventories: Mapping[str, DocumentRef]

    @classmethod
    def of(cls, run: SavedRun, bundles: Sequence[RoundBundle]) -> LeanDecisions:
        parts: tuple[SavedPart, ...] = (*bundles, run.uncovered)
        found: dict[str, tuple[SavedPart, DeterminationResult]] = {}
        for part in parts:
            for row in part.results:
                if row.claim.id in found:
                    raise LeanReportError(f"finding {row.claim.id} has two decisions")
                found[row.claim.id] = (part, row)
        known = {row.claim_id: row for row in run.claims.claims}
        if missing := sorted(known.keys() - found.keys()):
            raise LeanReportError(f"{len(missing)} findings have no decision, the first is {missing[0]}")
        if extra := sorted(found.keys() - known.keys()):
            raise LeanReportError(f"{len(extra)} decisions are about unknown findings, the first is {extra[0]}")
        for name, (_, row) in found.items():
            if row.claim != known[name].ref:
                raise LeanReportError(f"the decision about finding {name} is about another text of it")
        views = {id(part): _View(part) for part in parts}
        others = {row.contract.ref: views[id(row)] for row in bundles}
        items = (*(item for row in bundles for item in row.record.items), *run.uncovered.items)
        profiles = {row.inventory_id: row.build_profile for row in run.uncovered.inventories}
        result = cls(run.record, run.claims,
                     tuple(views[id(part)].finding(row, result, others) for row in run.claims.claims
                           for part, result in (found[row.claim_id],)),
                     tuple(row for row in items if row.ended is not None), total_cost(run.uncovered.items),
                     {row.contract.contract_id: row.contract.title for row in bundles},
                     tuple(dict.fromkeys(item for row in bundles for item in row.contract.bundled)),
                     {profiles[ref.id]: ref for ref in run.record.uncovered.inventories})
        result._check_counts()
        return result

    def _check_counts(self) -> None:
        if len(self.findings) != self.record.claim_count:
            raise LeanReportError(f"the run counted {self.record.claim_count} findings, the report has "
                                  f"{len(self.findings)}")
        listed = Counter(row.claim.source_id for row in self.findings)
        listed.update(row.source_id for row in self.claims.excluded)
        for source in self.claims.sources:
            if listed[source.source_id] != source.records:
                raise LeanReportError(f"source {source.source_id} had {source.records} records, the report accounts for "
                                      f"{listed[source.source_id]}")

    def with_outcome(self, outcome: Outcome) -> tuple[FindingDecision, ...]:
        return tuple(row for row in self.findings if row.result.outcome is outcome)

    @property
    def missing_files(self) -> tuple[str, ...]:
        """For each build with files that did not compile, how many there are and what that means for its findings."""
        return tuple(
            f"{row.unread_files:,} of {row.files:,} files of build profile {row.build_profile} did not compile"
            + (", so the Lean run says little about the findings of this build." if row.mostly_unread
               else ". No finding of this build can be refuted while a file is missing.")
            for row in self.record.builds if row.unread_files)

    @property
    def outcomes(self) -> Counter[Outcome]:
        return Counter(row.result.outcome for row in self.findings)

    @property
    def refutations(self) -> RefutationCount:
        return RefutationCount.of(row.result for row in self.findings)

    def memory_errors_beside(self, row: FindingDecision) -> tuple[
            tuple[FindingDecision, ...], tuple[FindingDecision, ...]]:
        """The confirmed memory errors in a program of this finding, and those whose program is not known to differ."""
        found = [other for other in self.findings if other.memory_error]
        return (tuple(other for other in found if other.programs & row.programs),
                tuple(other for other in found if not (other.programs and row.programs)))

    @property
    def libraries(self) -> Mapping[LibraryCopy, int]:
        """Every library with the number of refuted findings that rest on it. Unused copies in the target have 0."""
        found = Counter({LibraryCopy(row): 0 for row in self.bundled})
        for finding in self.with_outcome(Outcome.REFUTED):
            found.update({copy for row in finding.reliances for copy in row.copies})
        return found

    @property
    def reasons(self) -> tuple[tuple[UndecidedReason, int], ...]:
        """Why findings are undecided, the most frequent reason first."""
        counts = Counter(row.result.undecided_reason for row in self.findings if row.result.undecided_reason)
        return tuple(sorted(counts.items(), key=lambda item: (-item[1], item[0].value)))


def anchor_of(claim_id: str) -> str:
    """The place of a finding on the page. Claim IDs may hold characters that a link cannot."""
    return "f-" + hashlib.sha256(claim_id.encode()).hexdigest()[:16]


class _View:
    """One saved part with its records by reference. Finding a record's reference hashes it, so do it once."""

    def __init__(self, part: SavedPart) -> None:
        self.part = part
        self.contract, self.manifest = (
            (part.contract, part.manifest) if isinstance(part, RoundBundle) else (None, None))
        self.texts = assumption_index(self.contract, self.manifest) if self.contract and self.manifest else {}
        self.compiled = {item.key: item for row in part.inventories for item in row.functions}
        self.names = {item.key: item.qualified_name for row in (*part.kept_inventories, *part.inventories)
                      for item in row.functions}
        self.linked = {symbol: LibraryCopy(file=row.file, package=row.package) for row in (
            self.manifest.linked_libraries if self.manifest else ()) for symbol in row.symbols}
        self.propositions, self.checks = by_ref(part.propositions), by_ref(part.statement_checks)
        self.kept, self.history = by_ref(part.kept_results), {row.claim_id: row for row in part.history}

    def finding(self, claim: Claim, result: DeterminationResult, others: Mapping[DocumentRef, _View]) -> FindingDecision:
        reliances = [*self.reliances(result.assumptions)]
        checks = [CheckAnswerRow(use, self.checks.get(use.record) if use.record else None) for use in result.checks]
        for shared in result.shared:
            other = others.get(shared.contract)
            if other is None:
                raise LeanReportError(f"the decision about {claim.claim_id} rests on contract {shared.contract.id}, "
                                      "which the run did not publish")
            reliances.extend(other.reliances(shared.assumptions, shared.contract.id))
            checks.extend(CheckAnswerRow(use, other.checks.get(use.record) if use.record else None, shared.contract.id)
                          for use in shared.checks)
        kept = self.history[claim.claim_id].decision if claim.claim_id in self.history else None
        return FindingDecision(
            claim, result, self.part.contract_id, self.contract,
            self.propositions.get(result.proposition) if result.proposition else None,
            tuple(reliances), tuple(checks), self.kept.get(kept.result) if kept else None, self.names)

    def reliances(self, uses: Iterable[AssumptionUse], contract_id: str | None = None) -> Iterable[Reliance]:
        for use in uses:
            text = self.texts.get(use.assumption_id)
            if text is not None and text.content_sha256 != use.content_sha256:
                text = None
            ground = self._ground(use, text)
            of_library = ground is Ground.LIBRARY
            yield Reliance(ground, use, text, tuple(sorted({self.names.get(key, key) for key in use.callers})),
                           contract_id, self._documented(text) if of_library else None,
                           self._copies(text) if of_library else self._trusted(use))

    def _ground(self, use: AssumptionUse, text: ExternalAssumption | None) -> Ground:
        """The heading under which a report shows an assumption.

        A function of the target that the models leave out is described instead of modeled. That is a gap
        in the model of the reviewed code, so it is never shown as a library.
        """
        if use.support is AssumptionSupport.PROVED:
            return Ground.PROVED
        if use.support is AssumptionSupport.SEARCHED or text is not None and text.searched:
            return Ground.SEARCHED
        if self.manifest is not None and any(
                body.outside is None and self._bundled(body.key) is None
                for row in self.manifest.boundary_functions if use.assumption_id in row.assumption_ids
                for body in row.bodies):
            return Ground.DESCRIBED
        of_library = text is not None and text.kind is AssumptionKind.LIBRARY_BEHAVIOR
        if text is not None and of_library and any(
                row.kind in (DependencyKind.LIBRARY, DependencyKind.FUNCTION_CLOSURE)
                and self._in_target(row.subject) and self._bundled(row.subject) is None for row in text.describes):
            return Ground.DESCRIBED
        if use.support is AssumptionSupport.JUDGED:
            return Ground.JUDGED
        if of_library or (text is not None and text.guarantor is Guarantor.LIBRARY):
            return Ground.LIBRARY
        return Ground.OTHER

    def _in_target(self, key: str) -> bool:
        return key in self.compiled and self.compiled[key].in_target

    def _bundled(self, key: str) -> BundledLibrary | None:
        """The library that a compiled function in the target's repository belongs to, if it is not its own code."""
        row = self.compiled.get(key)
        if row is None or self.contract is None or not row.in_target:
            return None
        return bundled_library(row.source_path, row.qualified_name, self.contract.bundled)

    def _documented(self, text: ExternalAssumption | None) -> str | None:
        use = self.contract.library(text.library.library_id) if self.contract and text and text.library else None
        return use.terms.title if use and use.terms else None

    def _trusted(self, use: AssumptionUse) -> tuple[LibraryCopy, ...]:
        """The libraries that do what a search looked for, and are assumed to do it as documented."""
        copies = {(row.name, row.version, row.path): row for row in (self.contract.bundled if self.contract else ())}
        return tuple(
            LibraryCopy(file=row.path, package=Package(row.name, row.version, row.purl)) if row.purl
            else LibraryCopy(copies.get((row.name, row.version, row.path))) for row in use.third_party)

    def _copies(self, text: ExternalAssumption | None) -> tuple[LibraryCopy, ...]:
        """The code behind an assumption about a library. A function without a known origin gives an empty copy."""
        found = []
        for row in text.describes if text else ():
            if row.kind is not DependencyKind.LIBRARY:
                continue
            compiled = self.compiled.get(row.subject)
            if compiled is None:
                found.append(self.linked.get(row.subject, LibraryCopy()) if row.sha256 else LibraryCopy())
            elif compiled.outside:
                found.append(LibraryCopy(headers=compiled.outside.name))
            else:
                found.append(LibraryCopy(self._bundled(row.subject)))
        return tuple(dict.fromkeys(found)) or (LibraryCopy(),)


@dataclass(frozen=True, slots=True)
class ReasonText:
    label: str
    meaning: str


_R = UndecidedReason
REASONS: Mapping[UndecidedReason, ReasonText] = {
    _R.INCOMPLETE_CLAIM: ReasonText("The finding is incomplete", "It names no snapshot or no place in the code."),
    _R.NO_CLAIMED_FAILURE: ReasonText(
        "The finding names no failure", "It does not say what goes wrong, or no failure was chosen for it."),
    _R.RULE_NOT_MAPPED: ReasonText(
        "No statement form for this rule", "Nothing says which kind of statement would answer what the rule reports."),
    _R.NO_COMPONENT_CONTRACT: ReasonText(
        "No contract covers the code", "Nobody has written a component contract for this code yet."),
    _R.NO_ANSWERING_CONTRACT: ReasonText(
        "No single contract answers for this code",
        "Several contracts list the claimed code, and this run has no single one that answers for all of it."),
    _R.UNSET_DATA_NOT_COVERED: ReasonText(
        "The statement does not cover unset data",
        "The finding is about data that was never set, and the statement would not notice such data being passed on."),
    _R.SNAPSHOT_MISMATCH: ReasonText(
        "The source is not the same", "The finding is about other source than the contract, the model or the build."),
    _R.CODE_NOT_TRACEABLE: ReasonText(
        "The code was not found in the build", "No compiled function is known to contain the place the finding names."),
    _R.FUNCTION_NOT_IN_SCOPE: ReasonText(
        "The function is outside the contract", "The contract would have to list this function."),
    _R.FUNCTION_NOT_MODELED: ReasonText(
        "A function has no model", "The translator does not handle something in a function that the statement needs."),
    _R.PROPERTY_NOT_EXPRESSIBLE: ReasonText(
        "The failure cannot be stated", "No statement about the model says what the finding claims."),
    _R.STOP_NOT_ACCEPTED: ReasonText(
        "A stop would count as safe",
        "The statement, or a description it uses, accepts that the program stops. That does not answer this finding."),
    _R.STACK_USE_NOT_MODELED: ReasonText(
        "The models do not measure the stack",
        "The finding is or may be about running out of stack space, and no proof here would notice that."),
    _R.RELEASE_NOT_MODELED: ReasonText(
        "The models do not show what is never released",
        "The finding is or may be about something that is never given back, and no proof here would notice that."),
    _R.CONCURRENCY_NOT_MODELED: ReasonText(
        "The models show one thread",
        "The finding is or may be about locks, signals or other threads, and no proof here would notice that."),
    _R.COST_NOT_MODELED: ReasonText(
        "The models do not measure time or resources",
        "The finding is or may be about how long a call takes, whether it waits forever or how much it uses."),
    _R.FAILURE_NOT_COVERED: ReasonText(
        "The statement does not cover the failure",
        "The finding reports a kind of failure that no statement here covers, or that this one leaves out."),
    _R.FAILURE_CLASS_NOT_CONFIRMED: ReasonText(
        "It is not clear what the finding says goes wrong",
        "The second agent did not name the kind of failure that the author of the statement finds in its text."),
    _R.ELEMENT_BOUNDS_NOT_CHECKED: ReasonText(
        "The model may miss an access that runs into the next element of an array",
        "The finding is or may be about leaving one element of an array. The model reports an access that leaves the whole "
        "array, so it can confirm this finding but not refute it."),
    _R.USED_PART_NOT_CHECKED: ReasonText(
        "The model does not know which part of an array is in use",
        "The finding is or may be about going past the received bytes, the counted entries or the size of a vector. The memory "
        "behind that is allocated, so the model reports nothing there. It can confirm this finding but not refute it."),
    _R.ABSENT_ELEMENT_NOT_CHECKED: ReasonText(
        "The model may miss a read of an element that a container does not have",
        "The finding is or may be about using the result of a search that found nothing, or the first element of an empty "
        "container. The model often reports nothing there, so no proof here would notice that."),
    _R.MEMBER_BOUNDS_NOT_CHECKED: ReasonText(
        "The model may miss an access past a part of an object",
        "The finding is or may be about leaving an array or a member. The model does not report every access that ends "
        "in the next part of the same object, so it can confirm this finding but not refute it."),
    _R.DISPUTED_ASSUMPTION: ReasonText(
        "The finding disputes an assumption", "The statement takes for granted what the finding questions."),
    _R.INPUT_NOT_RULED_OUT: ReasonText(
        "The reported input may arrive",
        "The contract leaves out the input that the finding reports, and nothing shows that it never arrives."),
    _R.ASSUMPTIONS_NOT_SATISFIABLE: ReasonText(
        "The assumptions may contradict each other", "No input was found that meets them all, so a proof would be empty."),
    _R.CORRESPONDENCE_MISSING: ReasonText(
        "The model was not compared with the code", "No current test shows that the model does what the compiled code does."),
    _R.CORRESPONDENCE_DISAGREES: ReasonText(
        "The model differs from the code", "A test gave other results for the model than for the compiled code."),
    _R.CLAIMED_PLACE_NOT_COMPARED: ReasonText(
        "No test ran all of the claimed code",
        "The model was compared with the compiled code, but nothing shows that the comparison ran everything on the "
        "claimed lines. A mistake in the model could go unnoticed there."),
    _R.NO_PROOF_OR_COUNTEREXAMPLE: ReasonText(
        "No proof and no failing input", "The search ended without either."),
    _R.RESOURCE_LIMIT: ReasonText("A limit was reached", "The work stopped at its limit for time, tries or cost."),
    _R.NOT_REACHED: ReasonText(
        "The time ended before its turn", "Nobody looked for a proof yet. A later run continues with these findings."),
    _R.STATEMENT_NOT_BOUND: ReasonText(
        "The proof is not of the fixed statement", "What was proved is not exactly the statement that was fixed before."),
    _R.STATEMENT_NOT_ACCEPTED: ReasonText(
        "The check did not accept the statement", "The checking agent did not agree that the statement answers the finding."),
    _R.ASSUMPTION_NOT_SUPPORTED: ReasonText(
        "The check did not accept an assumption", "The checking agent did not find support for it in the source."),
    _R.CALLER_WITHOUT_SOURCE: ReasonText(
        "A direct caller has no source here",
        "The proof needs every direct caller of a function to keep a condition. One of them was made by the compiler or "
        "belongs to a library, for example because the function is called through a std::function. Nobody can read that "
        "call, so the check cannot say that the condition always holds."),
    _R.ASSUMPTION_UNCONFIRMED: ReasonText(
        "Nothing confirms a condition of the proof",
        "The proof rests on something that is checked in the compiled code, such as that a function never returns or "
        "that an exception ends the program. The check did not confirm it."),
    _R.MODEL_CONTRADICTED: ReasonText(
        "A model that it rests on is wrong",
        "On one input the compiled code did something that its model does not do. The search for another finding or an "
        "earlier round showed this. No proof about the models that ran for it counts until the same input was compared again "
        "and both agree."),
    _R.NATIVE_RESULT_NOT_MODELED: ReasonText(
        "The code did something that no run of the model did",
        "The language leaves the result open. None of the runs of the model that were tried had the result of the compiled "
        "code, so the model may be wrong."),
    _R.INPUTS_NOT_COMPARED: ReasonText(
        "No run of the compiled code could be compared",
        "The search ran the compiled code on some of its inputs, but every such run failed or could not be compared with "
        "the model."),
    _R.OBJECT_STATE_ASSUMED: ReasonText(
        "The state of an object was assumed", "The component's own code decides it, so it has to be proved."),
    _R.INTERNAL_FACT_NOT_PROVED: ReasonText(
        "A fact about an object is not proved", "A function that has to keep the fact true was not shown to do so."),
    _R.CALLERS_NOT_COVERED: ReasonText(
        "Callers in a program were not looked at", "Another program contains the code, or the list of programs is missing."),
    _R.DESCRIPTION_CONTRADICTED: ReasonText(
        "The code contradicts a description",
        "The proof rests on what a function outside the model is said to do. A recorded call of the real function did "
        "something else, or its compiled code can return although it is said never to."),
    _R.DESCRIPTION_TESTS_MISSING: ReasonText(
        "Real calls were not checked against a description",
        "The proof rests on what a function outside the model is said to do. Either the result of checking real calls "
        "against it is lost, or a real call broke an earlier text and nothing shows that the corrected one allows it."),
    _R.OTHER_BUILD_NOT_COVERED: ReasonText(
        "Another project may compile other code from this file",
        "The proof is about one project of the target. Another one also compiles the file, with other code or in a way "
        "that could not be compared, or nothing looked for one."),
    _R.OUTSIDE_ANSWER_NOT_SUPPORTED: ReasonText(
        "The check did not accept a scripted answer",
        "The failing run needs an outside function to do something that it may never do."),
    _R.WAITING_FOR_RECHECK: ReasonText(
        "Waiting to be checked again", "Something the earlier decision rests on changed, and the run did not get to it."),
    _R.AXIOM_NOT_ALLOWED: ReasonText("The proof uses a forbidden axiom", "It rests on an axiom that is not on the list."),
    _R.SENSITIVITY_NOT_SHOWN: ReasonText(
        "The statement may not notice the failure", "It was not shown to fail on code that has the claimed failure."),
    _R.COUNTEREXAMPLE_NOT_REPRODUCED: ReasonText(
        "The failing input did not fail in the real code", "The model fails on it and the compiled code did not."),
    _R.COUNTEREXAMPLE_NOT_FROM_ENTRY: ReasonText(
        "The failure was seen only below an entry",
        "It happened when an inner function was called directly. Nothing shows that the program gets there."),
    _R.MAP_ORDER_NOT_CHECKED: ReasonText(
        "The failing input has a map that may not exist",
        "In every std::map that a program builds, the keys are in order. In this input they are not, or their order "
        "could not be checked."),
    _R.LIBRARY_STATE_NOT_CHECKED: ReasonText(
        "The failing input has a library object that may not exist",
        "A global variable holds an object of the standard library. No program is known to have it as this input does."),
    _R.EXCEPTION_MAY_BE_CAUGHT: ReasonText(
        "The exception may be handled",
        "The function throws on an allowed input. Nothing shows that this ends one of the programs."),
    _R.INPUT_LIMITS_NOT_ACCEPTED: ReasonText(
        "The input limits may be incomplete", "The failing input may be one that the program never passes."),
    _R.COUNTEREXAMPLE_OUTSIDE_CLAIM: ReasonText(
        "Another failure was found", "The failing input shows a different failure from the one the finding claims."),
    _R.CONFLICTING_EVIDENCE: ReasonText("The evidence disagrees", "There is evidence for and against the finding."),
    _R.TOOL_FAILURE: ReasonText("A tool failed", "This says nothing about the finding. The run is incomplete."),
}


def words(value: StrEnum | str) -> str:
    """A code as words. Every value has to print, also one that was added after this was written."""
    return str(value).replace("_", " ")


def reason_text(reason: UndecidedReason) -> ReasonText:
    return REASONS.get(reason) or ReasonText(words(reason).capitalize(), "This reason has no description yet.")


OUTCOME_WORDS: Mapping[Outcome, str] = {
    Outcome.CONFIRMED: "Confirmed", Outcome.REFUTED: "Refuted",
    Outcome.UNDECIDED: "Undecided", Outcome.CODE_REMOVED: "Code removed",
}


def outcome_word(outcome: Outcome) -> str:
    return OUTCOME_WORDS.get(outcome) or words(outcome).capitalize()


_EFFECTS = {
    RemainingEffect.MAY_ABORT: "The program may still stop here, which can be a denial of service.",
    RemainingEffect.MAY_THROW: "The code may still end with an exception.",
}


def limits_of(result: DeterminationResult) -> tuple[str, ...]:
    """What a reader has to know before relying on a refutation. Uses no text of the target."""
    if result.outcome is not Outcome.REFUTED:
        return ()
    limits = []
    if judged := len(result.judged):
        limits.append(f"Rests on {judged} assumption{'s' * (judged > 1)} about the target that an agent judged and "
                      "nothing proved.")
    if result.ruled_out_inputs:
        limits.append("The code may well fail on the reported input. An agent judged that this input never arrives.")
    if result.claimed_lines is not None:
        limits.append("The comparison of the model with the compiled code recorded no code on some of the claimed lines.")
    if not result.carries_over:
        limits.append("Holds for the analysed build and does not carry over to the deployed program.")
    limits.extend(_EFFECTS.get(row) or f"Still possible: {words(row)}." for row in result.remaining_effects)
    return tuple(limits)


def summary_line(result: DeterminationResult) -> str:
    """The decision in one line without any text of the target, so that it is safe in every report."""
    if result.outcome is Outcome.CONFIRMED:
        return "Confirmed. The failure was reproduced in the compiled code."
    if result.outcome is Outcome.REFUTED:
        return " ".join(("Refuted by a proof about the generated model.", *limits_of(result)))
    if result.outcome is Outcome.CODE_REMOVED:
        return "Code removed. This does not say that the finding was wrong."
    if result.undecided_reason is not None:
        return f"Undecided. {reason_text(result.undecided_reason).label}."
    return f"{outcome_word(result.outcome)}."


def make_marks(decisions: LeanDecisions, claims_of: Mapping[str, Sequence[str]], left_out: Mapping[str, str],
               move_refuted: bool, rejected: Collection[str] = ()) -> LeanMarks:
    """Marks for the findings of a review.

    ``claims_of`` has the claims that each finding of the review became, and ``left_out`` says why a
    finding became none. A finding counts as refuted only when every claim made from it is. ``rejected``
    has the findings that the review itself rejected.
    """
    results = {row.claim.claim_id: row.result for row in decisions.findings}
    marks = {name: FindingMark(NO_DECISION, f"{NO_DECISION}. Left out when the findings were read: {why}.")
             for name, why in left_out.items()}
    for name, claim_ids in claims_of.items():
        rows = [results[item] for item in claim_ids]
        texts = list(dict.fromkeys(map(summary_line, rows)))
        marks[name] = FindingMark(
            " / ".join(dict.fromkeys(outcome_word(row.outcome) for row in rows)),
            texts[0] if len(texts) == 1 else " ".join(f"({at}) {text}" for at, text in enumerate(texts, 1)),
            all(row.outcome is Outcome.REFUTED for row in rows))
    return LeanMarks(marks, move_refuted, decisions.record.complete, tuple(
        item for name in sorted(rejected) for item in claims_of[name] if results[item].outcome is Outcome.CONFIRMED),
        decisions.missing_files)
