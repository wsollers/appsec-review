"""Give every claim one frozen statement or one undecided result."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from appsec_review.inference.errors import ExecutionContractError
from appsec_review.lean.asking import printable
from appsec_review.lean.determination import failures as failure_classes
from appsec_review.lean.determination.acceptance import undecided
from appsec_review.lean.determination.answering import ContractChoice
from appsec_review.lean.determination.bundle import RoundBundle
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.dependencies import DependencyChange
from appsec_review.lean.determination.helper_module import with_definitions
from appsec_review.lean.determination.identity import Cost
from appsec_review.lean.determination.mapping import Choice, compiled_code, freeze, templates_for
from appsec_review.lean.determination.model import ModelFunction, assumption_index
from appsec_review.lean.determination.proposition import (
    FrozenProposition,
    Property,
    check_coverage,
    check_proposition,
)
from appsec_review.lean.determination.render import NotRendered, read_versions, version_of
from appsec_review.lean.determination.result import DeterminationResult, EarlierDecision
from appsec_review.lean.determination.reuse import follow_on
from appsec_review.lean.determination.rounds import RoundItem, total_cost
from appsec_review.lean.determination.tracing import TraceStatus, functions_at
from appsec_review.lean.determination.triage import ReadyClaim, triage
from appsec_review.lean.determination.vocabulary import (
    ClaimGap,
    DecisionBasis,
    Disposition,
    FailureClass,
    ItemKind,
    Outcome,
    PropertyTemplate,
    UndecidedReason,
)

from .author import Answer, Author, Reply, describe_question, named_classes
from .compiler import Compiled, Compiler, Failure
from .inputs import Component, EarlierRound, Inputs
from .records import ClaimRow, Route, StatementTry, TryResult
from .settings import PropositionFreezeSettings
from .source import Shown

R = UndecidedReason
_FREE = Cost(cost_microusd=0)
# The other reasons say something about the claim or its code, so no other choice can answer it.
_ANOTHER_CHOICE = frozenset({R.PROPERTY_NOT_EXPRESSIBLE, R.STOP_NOT_ACCEPTED, R.UNSET_DATA_NOT_COVERED,
                             R.NO_CLAIMED_FAILURE,
                             R.FUNCTION_NOT_IN_SCOPE})
_NEEDS_A_MODEL = frozenset({R.NO_COMPONENT_CONTRACT, R.SNAPSHOT_MISMATCH, R.FUNCTION_NOT_IN_SCOPE,
                            R.FUNCTION_NOT_MODELED})


@dataclass(frozen=True, slots=True)
class Kept:
    """An earlier statement that still holds. ``compiled`` is false when its imports were rebuilt."""

    claim: Claim
    component: Component
    statement: FrozenProposition
    compiled: bool


@dataclass(frozen=True, slots=True)
class Open:
    """A claim that needs a statement. ``claim`` is restated for the snapshot of the model.

    ``functions`` gives, for each function the author can choose, that function and its other compiled
    versions that the statement covers with it.
    """

    claim: Claim
    component: Component
    functions: Mapping[str, tuple[str, ...]]
    templates: tuple[PropertyTemplate, ...]


Work = Kept | Open | DeterminationResult


@dataclass(frozen=True, slots=True)
class Done:
    row: ClaimRow
    record: FrozenProposition | DeterminationResult
    item: RoundItem | None


@dataclass(frozen=True, slots=True)
class _Verdict:
    """What became of one usable answer. ``reason`` is the claim's own if no later try succeeds."""

    result: TryResult
    explanation: str
    reason: UndecidedReason | None = None
    subject: str | None = None
    again: bool = False
    proposition: FrozenProposition | None = None
    compiled: Compiled = Compiled(None, 0, ())


@dataclass(slots=True)
class _Session:
    """The tries for one claim. ``fixed`` holds what a later try may not change.

    ``classes`` holds every kind of failure that any answer named, so a later one can add to them but never
    drop one to get a statement.
    """

    tries: list[StatementTry] = field(default_factory=list)
    fixed: dict[str, Any] = field(default_factory=dict)
    rejected: list[dict[str, Any]] = field(default_factory=list)
    classes: frozenset[FailureClass] = frozenset()

    @property
    def failure_classes(self) -> tuple[FailureClass, ...]:
        return tuple(row for row in FailureClass if row in self.classes)

    def name(self, classes: frozenset[FailureClass]) -> None:
        if classes - self.classes:
            self.classes |= classes
            self.fixed["failure_classes"] = [row.value for row in self.failure_classes]


def model_module(function: ModelFunction) -> str:
    assert function.model_symbol is not None
    return function.model_symbol.removesuffix(".run")


def _covers(claimed: set[str], function: ModelFunction, stated: Iterable[str], component: Component) -> bool:
    """Whether a statement about these compiled versions of the function covers the claimed code.

    Code that only another version runs may be missing if the statement has a compiled version of it.
    ``mapping.freeze`` allows the same.
    """
    graph = component.graph
    covered = {row.key: row for item in stated for row in component.manifest.closure(item)}
    missing = claimed - covered.keys()
    if not missing:
        return True
    known = {version_of(row) for row in covered.values()}
    return missing <= compiled_code(function, graph) and {version_of(graph.rows[key]) for key in missing} <= known


def candidate_functions(claim: Claim, component: Component, choice: ContractChoice) -> dict[str, tuple[str, ...]]:
    """The contract functions that a statement about all the claimed code can be about, as in ``Open.functions``.

    Of several compiled versions of a function only one is offered, because a statement about it covers
    the others. A function that the contract does not answer for is not offered. The functions that call
    least come first, so a reason names the claimed function before its callers. Raises ``NotRendered``
    when there is none, because no answer of the author could change that.
    """
    manifest, graph = component.manifest, component.graph
    claimed = {key for place in claim.locations for key in functions_at(place, graph)}
    found: dict[str, tuple[str, ...]] = {}
    offered: set[object] = set()
    blocked: list[ModelFunction] = []
    unusable: list[NotRendered] = []
    elsewhere: list[ModelFunction] = []
    scoped = [function for row in component.contract.functions
              if (function := manifest.function(row.function_id)) is not None]
    for function in sorted(scoped, key=lambda row: len(manifest.closure(row.function_id))):
        if (not function.in_target or function.compiler_generated or function.key not in graph.rows
                or version_of(function) in offered):
            continue
        fault: NotRendered | None = None
        stated: tuple[str, ...] = (function.function_id,)
        missing = next((row for row in manifest.closure(function.function_id) if not row.modeled), None)
        if missing is None:
            try:
                stated = read_versions(Property(PropertyTemplate.NO_UNDEFINED_BEHAVIOR), function, component.contract,
                                       manifest).function_ids
            except NotRendered as error:
                fault = error
        if not _covers(claimed, function, stated, component):
            continue
        if not all(choice.answers(component.contract.contract_id, item) for item in stated):
            elsewhere.append(function)
        elif missing is not None:
            blocked.append(missing)
        elif fault is not None:
            unusable.append(fault)
        else:
            found[function.function_id] = stated
            offered.add(version_of(function))
    if found:
        return found
    if unusable:
        raise unusable[0]
    if blocked:
        raise NotRendered(R.FUNCTION_NOT_MODELED,
                          f"{blocked[0].qualified_name} has no model: {blocked[0].not_modeled_detail}",
                          blocked[0].function_id)
    if elsewhere:
        raise NotRendered(R.NO_ANSWERING_CONTRACT, f"a statement would have to be about {elsewhere[0].qualified_name}, "
                          f"and {component.contract.contract_id} does not answer for it", elsewhere[0].function_id)
    rows = sorted((graph.rows[key] for key in claimed), key=lambda row: (row.qualified_name, row.unit or ""))
    versions = [row for row in rows if sum(version_of(row) == version_of(other) for other in rows) > 1]
    raise NotRendered(
        R.FUNCTION_NOT_IN_SCOPE,
        "no single function of the component contract covers all the claimed code" + (
            ". The build has several compiled versions of it, and no contract function reaches them all: "
            + ", ".join(f"{row.qualified_name} in {row.unit or 'an unnamed unit'}" for row in versions)
            if versions else ""),
        ", ".join(dict.fromkeys(row.qualified_name for row in rows)) or None)


def left_out(statement: FrozenProposition, component: Component) -> str:
    """A sentence that names each compiled version of the function that the statement lacks, and why. Often empty."""
    manifest, function = component.manifest, component.manifest.function(statement.function_id)
    assert function is not None
    stated = {row.key for item in statement.stated_functions if (row := manifest.function(item)) is not None}
    lacking = [row for key, row in component.graph.rows.items()
               if key not in stated and version_of(row) == version_of(function)]
    if not lacking:
        return ""
    why = dict.fromkeys((row.key for row in manifest.functions), "the earlier statement was written without it")
    try:
        why |= {row.key: error.explanation for row, error in read_versions(
            statement.property, function, component.contract, manifest).left}
    except NotRendered:
        pass  # Only the reason is lost. Whether the statement holds is checked elsewhere.
    return f". It does not cover {function.qualified_name} as compiled in " + "; or in ".join(
        f"{row.unit or 'an unnamed unit'}, because {why.get(row.key, 'the model of the component does not have it')}"
        for row in sorted(lacking, key=lambda row: (row.unit or "", row.key)))


def _lacks_classes(claim: Claim, statement: FrozenProposition) -> bool:
    """An older statement whose author did not say what the finding reports. Nothing could decide it now."""
    return failure_classes.needs_classes(claim) and not statement.mapping.failure_classes


class Freezer:
    """``record`` stores a try's documents and ``shown`` reads source. Both are given by the job."""

    def __init__(self, inputs: Inputs, settings: PropositionFreezeSettings, author: Callable[[], Author],
                 compiler: Callable[[Component], Compiler],
                 shown: Callable[[Claim, Iterable[str], Component], Shown],
                 record: Callable[[str, Mapping[str, Any]], None]) -> None:
        self.inputs, self.settings, self.choice = inputs, settings, inputs.answering
        self.author, self.compiler, self.shown, self.record = author, compiler, shown, record

    # Deciding what a claim needs

    def route(self, claim: Claim) -> Work:
        return self._kept(claim) or self.open(claim)

    def _kept(self, claim: Claim) -> Kept | None:
        for row in self.inputs.rounds:
            planned = row.upkeep(claim)
            statement = row.statement(claim)
            if (planned is None or planned.statement is None or not planned.statement.kept or statement is None
                    or statement.claim != claim.ref or statement.ref != planned.statement.previous
                    or _lacks_classes(claim, statement)):
                continue
            component = next(item for item in self.inputs.components if item.contract.contract_id == row.contract_id)
            assert isinstance(row.bundle, RoundBundle)
            contract, manifest, before = component.contract, component.manifest, row.bundle.manifest
            routed = self._routed(planned.followed.claim)
            if (not isinstance(routed, ReadyClaim) or routed.contract_id != contract.contract_id
                    or not all(self.choice.answers(contract.contract_id, item) for item in statement.stated_functions)):
                continue
            if (check_proposition(statement, planned.followed.claim, contract, manifest)
                    if statement.snapshot.same_source(manifest.snapshot)
                    else check_coverage(statement, contract, manifest)):
                continue
            return Kept(claim, component, statement, (before.modules, before.support_library, before.lean_toolchain)
                        == (manifest.modules, manifest.support_library, manifest.lean_toolchain))
        return None

    def open(self, claim: Claim) -> Open | DeterminationResult:
        """The claim ready for the author, or why it gets no statement."""
        routed = self._triage(claim)
        if isinstance(routed, DeterminationResult):
            return self._settled(claim, routed)
        component = next(row for row in self.inputs.components if row.contract.contract_id == routed.contract_id)
        try:
            return Open(routed.claim, component, candidate_functions(routed.claim, component, self.choice),
                        templates_for(routed.claim))
        except NotRendered as error:
            return undecided(claim, error.reason, error.explanation, subject=error.subject,
                             contract=component.contract.ref, model=component.manifest.ref)

    def _routed(self, claim: Claim) -> ReadyClaim | DeterminationResult:
        found = triage((claim,), (row.modeled for row in self.inputs.components), self.inputs.unmodeled, self.choice)
        return (*found.ready, *found.results)[0]

    def _triage(self, claim: Claim) -> ReadyClaim | DeterminationResult:
        found = self._routed(claim)
        if isinstance(found, ReadyClaim):
            return found
        for row in self.inputs.rounds:
            planned = row.upkeep(claim)
            if planned is None or ClaimGap.LOCATION_NOT_IN_SNAPSHOT in planned.followed.claim.gaps:
                continue
            followed = replace(claim, snapshot=planned.followed.claim.snapshot,
                               locations=planned.followed.claim.locations).with_gaps()
            if followed.ref == claim.ref and isinstance(again := self._routed(followed), ReadyClaim):
                return again
        return found

    def _settled(self, claim: Claim, result: DeterminationResult) -> DeterminationResult:
        """The most specific reason why the claim gets no statement. No other contract than the answering one gives it."""
        if result.undecided_reason in (R.NO_ANSWERING_CONTRACT, R.TOOL_FAILURE):
            return result
        answering = result.contract.id if result.contract else None
        if answering is None and result.undecided_reason in _NEEDS_A_MODEL:
            paths = {row.path for row in claim.locations}
            for contract in self.inputs.unmodeled:
                same_target = claim.snapshot is not None and contract.snapshot.target == claim.snapshot.target
                if paths & {row.source_path for row in contract.functions} or (
                        same_target and result.undecided_reason is R.NO_COMPONENT_CONTRACT):
                    return undecided(claim, R.TOOL_FAILURE, f"the model of {contract.contract_id} was not generated",
                                     subject=contract.contract_id, contract=contract.ref)
        for row in self.inputs.rounds:
            if answering is not None and row.contract_id not in (None, answering):
                continue
            lost = row.not_followed.get(row.claims.get(claim.claim_id, ""))
            if lost and result.undecided_reason in _NEEDS_A_MODEL:
                return undecided(claim, R.CODE_NOT_TRACEABLE, lost)
            planned = row.upkeep(claim)
            if planned is None:
                continue
            if planned.followed.status is TraceStatus.REMOVED:
                return undecided(claim, R.CODE_NOT_TRACEABLE,
                                 f"{planned.followed.reason}; the source must be searched to confirm it")
            settled = planned.result
            if (settled is not None and settled.outcome is Outcome.UNDECIDED and settled.claim == claim.ref
                    and settled.basis is not DecisionBasis.CARRIED_OVER and settled.proposition is None):
                return settled
        return result

    def needed_modules(self, work: Work) -> tuple[str, ...]:
        """The model modules that must compile before the claim is worth a model call."""
        if isinstance(work, Open):
            rows = [work.component.manifest.function(item) for row in work.functions.values() for item in row]
            return tuple(sorted({model_module(row) for row in rows if row is not None}))
        if isinstance(work, Kept) and not work.compiled:
            return tuple(name for name in work.statement.statement.imports if name in work.component.modules)
        return ()

    # Producing the record

    def finish(self, claim: Claim, work: Work) -> Done:
        """Never raises for a fault of one claim, so that no claim is lost."""
        session = _Session()
        try:
            if isinstance(work, Kept):
                done = self._keep(work)
                if done is not None:
                    return done
                work = self.open(claim)
            if isinstance(work, DeterminationResult):
                return self._undecided(claim, work, session)
            return self._write(claim, work, session)
        except ExecutionContractError:
            raise
        except Exception as error:  # noqa: BLE001 - reported on the claim
            return self._undecided(claim, undecided(
                claim, R.TOOL_FAILURE,
                printable(f"the claim could not be processed: {type(error).__name__}: {error}")), session)

    def _keep(self, work: Kept) -> Done | None:
        compiled = Compiled(None, 0, ())
        if not work.compiled:
            compiled = self.compiler(work.component).check(work.statement.statement)
            self.record(f"{work.claim.ref.sha256}/kept", {"outcomes": compiled.outcomes})
            if compiled.failure is not None:
                return None
        ref = work.statement.ref
        reason = "the statement still holds for this version"
        return Done(
            ClaimRow(work.claim.ref, work.component.contract.contract_id, Route.KEPT, ref, None,
                     printable(reason + left_out(work.statement, work.component)), compiled.cost, ()),
            work.statement,
            RoundItem(ItemKind.PROPOSITION, work.statement.proposition_id, Disposition.REUSED, reason, (), None,
                      None, ref, ref, compiled.cost))

    def _write(self, claim: Claim, work: Open, session: _Session) -> Done:
        component, compiler = work.component, self.compiler(work.component)
        compiler.prepare(self.needed_modules(work))
        failures: list[tuple[str, Failure]] = []
        usable: dict[str, tuple[str, ...]] = {}
        for item, versions in work.functions.items():
            failed = [(name, failure) for name in versions if (row := component.manifest.function(name)) is not None
                      and (failure := compiler.failure(model_module(row))) is not None]
            failures += failed
            if not failed:
                usable[item] = versions
        if not usable:
            name, worst = failures[0]
            what = "was rejected by Lean" if worst.rejected else "was not compiled"
            return self._undecided(claim, self._not_frozen(
                work, worst.reason, f"the generated model of {name} {what}: {worst.explanation}", name), session)
        author, retry = self.author(), self.settings.retry
        base = describe_question(work.claim, component, usable, work.templates,
                                 self.shown(work.claim, [item for row in usable.values() for item in row], component))
        examined = unusable = 0
        while True:
            asked = {**base, **({"fixed": dict(session.fixed)} if session.fixed else {}),
                     **({"rejected_answers": list(session.rejected)} if session.rejected else {})}
            replies = author.choose(asked, work.claim, retry.max_attempts - unusable)
            for reply in replies:
                if "failure_classes" in base:
                    session.name(named_classes(reply.answered))
                if reply.answer is None:
                    unusable += 1
                    self._note(claim, session, reply, _Verdict(TryResult(reply.fault or TryResult.MODEL_FAILED),
                                                               reply.explanation))
            answer = replies[-1].answer
            if answer is None:
                return self._undecided(claim, self._not_frozen(
                    work, R.TOOL_FAILURE, f"the model gave no usable answer: {replies[-1].explanation}"), session)
            examined += 1
            verdict = self._examine(work, usable, answer, replies[-1], session)
            self._note(claim, session, replies[-1], verdict)
            if verdict.proposition is not None:
                return self._frozen(claim, component, verdict.proposition, session)
            if not verdict.again or examined >= self.settings.max_statement_tries:
                assert verdict.reason is not None
                return self._undecided(claim, self._not_frozen(
                    work, verdict.reason, verdict.explanation, verdict.subject), session)

    def _examine(self, work: Open, usable: Mapping[str, tuple[str, ...]], answer: Answer, reply: Reply,
                 session: _Session) -> _Verdict:
        """Freeze and compile one answer, and settle what the next one may not change."""
        try:
            failure_classes.check_classes(work.claim, session.failure_classes)
        except NotRendered as error:
            return _Verdict(TryResult.REFUSED if answer.property else TryResult.NO_PROPERTY,
                            printable(error.explanation), error.reason, error.subject)
        if failure_classes.needs_classes(work.claim) and not session.failure_classes:
            return _Verdict(TryResult.REFUSED if answer.property else TryResult.NO_PROPERTY,
                            printable(f"the author finds no failure in the text of the finding: {answer.rationale}"),
                            R.NO_CLAIMED_FAILURE)
        if answer.property is None or answer.function_id is None:
            return _Verdict(TryResult.NO_PROPERTY, printable(f"no template fits the finding: {answer.rationale}"),
                            R.PROPERTY_NOT_EXPRESSIBLE)
        try:
            chosen = {"function_id": answer.function_id, "template": answer.property.template.value,
                      "may_throw": answer.property.may_throw, "may_abort": answer.property.may_abort,
                      "error_kinds": sorted(answer.error_kinds),
                      "assumptions": [{"assumption_id": item, "excludes_finding": excludes}
                                      for item, excludes in answer.assumptions]}
            if answer.claimed_failure is not None:
                session.fixed.setdefault("claimed_failure", answer.claimed_failure)
            changed = [name for name in chosen if name in session.fixed and session.fixed[name] != chosen[name]]
            if changed:
                verdict = _Verdict(
                    TryResult.REFUSED, printable(f"{', '.join(changed)} may not change after an answer was rejected: "
                                                 f"{session.rejected[-1]['why'] if session.rejected else ''}"),
                    R.PROPERTY_NOT_EXPRESSIBLE, again=True)
            else:
                verdict = self._check(work, usable, answer, reply, session, chosen)
        except ExecutionContractError:
            raise
        except Exception as error:  # noqa: BLE001 - the model call before it has to be recorded
            return _Verdict(TryResult.TOOL_FAILED, printable(f"{type(error).__name__}: {error}"), R.TOOL_FAILURE)
        if verdict.again:
            session.rejected.append({"answer": reply.answered, "why": verdict.explanation, **(
                {"lean": with_definitions(verdict.proposition.statement)} if verdict.proposition else {})})
        return replace(verdict, proposition=None) if verdict.result is not TryResult.FROZEN else verdict

    def _check(self, work: Open, usable: Mapping[str, tuple[str, ...]], answer: Answer, reply: Reply,
               session: _Session, chosen: Mapping[str, Any]) -> _Verdict:
        component = work.component
        assert answer.property is not None and answer.function_id is not None
        found = freeze(work.claim, Choice(answer.function_id, answer.property, answer.rationale, reply.agent,
                                          answer.error_kinds, answer.claimed_failure,
                                          answer.disputed_assumption_ids, failure_classes=session.failure_classes),
                       component.contract, component.manifest, component.graph)
        if isinstance(found, DeterminationResult):
            assert found.undecided_reason is not None
            refused = found.explanation.partition(":")[0]
            if refused in ("may_throw", "may_abort"):
                session.fixed[refused] = False
            # An assumption as the subject means that the contract says too little about an outside function.
            of_the_function = (found.undecided_reason is R.FUNCTION_NOT_IN_SCOPE
                               or found.undecided_subject in assumption_index(component.contract, component.manifest))
            another = found.undecided_reason in _ANOTHER_CHOICE and (not of_the_function or len(usable) > 1)
            return _Verdict(TryResult.REFUSED, found.explanation, found.undecided_reason, found.undecided_subject,
                            another)
        compiled = self.compiler(component).check(found.statement)
        failure = compiled.failure
        if failure is None:
            return _Verdict(TryResult.FROZEN, "the statement compiles", proposition=found, compiled=compiled)
        if not failure.rejected:
            return _Verdict(TryResult.TOOL_FAILED, failure.explanation, failure.reason, proposition=found,
                            compiled=compiled)
        session.fixed.update(chosen)
        return _Verdict(TryResult.COMPILE_FAILED, printable(f"Lean rejected the statement: {failure.explanation}"),
                        R.PROPERTY_NOT_EXPRESSIBLE, again=True, proposition=found, compiled=compiled)

    def _note(self, claim: Claim, session: _Session, reply: Reply, verdict: _Verdict) -> None:
        number = len(session.tries) + 1
        folder = f"{claim.ref.sha256}/{number:02d}"
        answer, spent = reply.answer, verdict.compiled.milliseconds
        chosen = answer.property if answer else None
        source = verdict.proposition.statement.source if verdict.proposition else None
        session.tries.append(StatementTry(
            number, verdict.result, verdict.reason if verdict.result is TryResult.REFUSED else None,
            verdict.explanation,
            replace(reply.cost, wall_ms=reply.cost.wall_ms + spent, container_ms=spent), reply.usage_reported,
            reply.agent.provider, reply.agent.model, chosen.template if chosen else None,
            answer.function_id if answer else None, chosen.may_throw if chosen else None,
            chosen.may_abort if chosen else None,
            verdict.proposition.statement_sha256 if verdict.proposition else None, folder, reply.refused_by))
        self.record(folder, {"request": reply.asked, "answer": reply.answered, "statement": source,
                             "outcomes": verdict.compiled.outcomes})

    # Records

    def _earlier(self, claim: Claim, contract_id: str | None) -> EarlierRound | None:
        """The round whose decision this run continues, when several components had the claim."""
        known = [row for row in self.inputs.rounds if row.decision(claim) is not None]
        return min(known, key=lambda row: (row.contract_id != contract_id,
                                           row.statement(claim) is None), default=None)

    def _not_frozen(self, work: Open, reason: UndecidedReason, explanation: str,
                    subject: str | None = None) -> DeterminationResult:
        return undecided(work.claim, reason, printable(explanation), subject=subject,
                         contract=work.component.contract.ref, model=work.component.manifest.ref)

    def _before(self, claim: Claim, contract_id: str | None,
                ) -> tuple[EarlierDecision | None, FrozenProposition | None, tuple[DependencyChange, ...]]:
        """The earlier decision and statement of the claim, and what changed for the statement."""
        row = self._earlier(claim, contract_id)
        if row is None:
            return None, None, ()
        planned, statement = row.upkeep(claim), row.statement(claim)
        changes = planned.statement.changes if planned and planned.statement else ()
        return row.decision(claim), statement, changes

    def _frozen(self, claim: Claim, component: Component, found: FrozenProposition, session: _Session) -> Done:
        contract_id = component.contract.contract_id
        cost = total_cost(session.tries)  # type: ignore[arg-type]
        _, previous, changes = self._before(claim, contract_id)
        reason = ("the claim had no statement" if previous is None else
                  "the earlier statement does not hold for this version" if changes or not _lacks_classes(claim, previous)
                  else "the author of the earlier statement did not say which kinds of failure the finding reports")
        return Done(
            ClaimRow(claim.ref, contract_id, Route.WRITTEN, found.ref, None,
                     printable("the statement was frozen" + left_out(found, component)), cost, tuple(session.tries)),
            found,
            RoundItem(ItemKind.PROPOSITION, found.proposition_id,
                      Disposition.GENERATED if previous is None else Disposition.REGENERATED, reason, changes, None,
                      None, previous.ref if previous else None, found.ref, cost))

    def _undecided(self, claim: Claim, result: DeterminationResult, session: _Session) -> Done:
        contract_id = result.contract.id if result.contract else None
        cost = total_cost(session.tries) if session.tries else _FREE  # type: ignore[arg-type]
        decision, statement, changes = self._before(claim, contract_id)
        result = replace(result, cost=cost)
        if result.previous is None and decision is not None:
            result = follow_on(result, decision, printable(f"no statement was frozen: {result.explanation}"))
        lost = result.undecided_reason is R.CODE_NOT_TRACEABLE
        return Done(
            ClaimRow(claim.ref, contract_id, Route.WRITTEN if session.tries else Route.SETTLED, result.ref,
                     result.undecided_reason, result.explanation, cost, tuple(session.tries)),
            result,
            None if statement is None else RoundItem(
                ItemKind.PROPOSITION, f"proposition:{claim.claim_id}",
                Disposition.UNTRACEABLE if lost else Disposition.INVALIDATED, result.explanation, changes, None,
                None, statement.ref, None, _FREE))

    def ended(self, claims: Iterable[Claim]) -> tuple[RoundItem, ...]:
        """Earlier statements whose claim is no longer in the claim set."""
        current = tuple(claims)
        rows: dict[str, RoundItem] = {}
        for earlier in self.inputs.rounds:
            continued = {earlier.claims.get(row.claim_id) for row in current}
            for statement in earlier.bundle.propositions:
                if statement.claim.id not in continued:
                    rows.setdefault(statement.proposition_id, RoundItem(
                        ItemKind.PROPOSITION, statement.proposition_id, Disposition.RETIRED,
                        "the claim is no longer in the claim set", (), None, None, statement.ref, None, _FREE))
        return tuple(rows.values())
