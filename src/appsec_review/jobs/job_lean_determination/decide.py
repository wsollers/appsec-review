"""Works through the claims: what the last round settled, a failing input, and then a proof.

One claim never stops another. Whatever goes wrong with a claim is recorded in its own result.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
import hashlib
from pathlib import Path
import time
from typing import Any, Protocol, TypeVar

from appsec_review.jobs.job_lean_claim_intake.current_code import TargetFiles
from appsec_review.jobs.job_lean_statement_check.asking import Reply
from appsec_review.lean.asking import printable
from appsec_review.lean.determination.acceptance import (
    check_determination,
    check_removal,
    code_removed,
    model_obstacles,
    not_covered,
    refutation_obstacles,
)
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.counterexample import (
    Assumptions,
    BrokenDescription,
    SearchResult,
    SensitivityResult,
    version_evidence,
)
from appsec_review.lean.determination.description_tests import (
    and_found,
    basis_of,
    checkable_descriptions,
    description_sha256,
)
from appsec_review.lean.determination.disagreements import model_disagreement
from appsec_review.lean.determination.identity import Cost, DocumentRef
from appsec_review.lean.determination.inventory import CallGraph, SnapshotInventory
from appsec_review.lean.determination.model import (
    Contradiction,
    DescriptionBasis,
    DescriptionTests,
    ModelDisagreement,
    NativeBuild,
)
from appsec_review.lean.determination.proposition import FrozenProposition, LeanStatement, Property
from appsec_review.lean.determination.render import NotRendered, read_question, render_statement
from appsec_review.lean.determination.result import DeterminationResult, ScriptedAnswer
from appsec_review.lean.determination.reuse import carry_forward, follow_on, repeated_claims
from appsec_review.lean.determination.source_search import SourceSearch, find_definitions, source_name
from appsec_review.lean.determination.statement_check import StatementCheck, has_known_caller, input_limits_sha256
from appsec_review.lean.determination.tracing import removal_evidence
from appsec_review.lean.determination.upkeep import UpkeepAction
from appsec_review.lean.determination.vocabulary import (
    CheckAnswer,
    CheckSubject,
    DisagreementKind,
    FunctionRole,
    PropertyTemplate,
    UndecidedReason,
)
from appsec_review.storage.atomic import canonical_json_sha256
from appsec_review.storage.shared import PublicationThreadPoolExecutor

from .inputs import Ground, Inputs
from .measure import Meter, Preparation
from .outcome import Case, confirm, leave_undecided, obstacle_text, reconsider, refute, stop_at_obstacles
from .proving import Attempt, KnownProof
from .records import LeanUse, Route, Step, StepKind, StepResult

# With these in the way, a failing input would not confirm the claim either.
_NO_ANSWER_POSSIBLE = (UndecidedReason.STATEMENT_NOT_ACCEPTED, UndecidedReason.FAILURE_CLASS_NOT_CONFIRMED)
# How the search makes its inputs, as the record of a wrong description names it.
_GENERATOR = "counterexample-search/1"
# The longest input that such a record holds.
_LONGEST_CASE = 10_000
T = TypeVar("T")


class Tools(Protocol):
    """What ``ComponentTools`` offers to the search for an input."""

    def open_search(self) -> None: ...
    def open_checker(self) -> None: ...
    def search(self, claim: Claim, proposition: FrozenProposition,
               entries: Iterable[tuple[str, LeanStatement]]) -> SearchResult: ...
    def sensitivity(self, claim: Claim, proposition: FrozenProposition) -> SensitivityResult: ...
    def native_build(self, seen: BrokenDescription) -> NativeBuild: ...


class Prover(Protocol):
    """Looks for a proof of one statement. ``known`` are earlier proofs, which are only a place to start."""

    def __call__(self, ground: Ground, statement: FrozenProposition, known: Sequence[KnownProof], folder: str,
                 deadline: float) -> Attempt: ...


class AskAbout(Protocol):
    """Asks the checking agent whether an outside function can give an answer that the search chose."""

    def __call__(self, answer: ScriptedAnswer, graph: CallGraph, folder: str) -> Reply: ...


class Store(Protocol):
    """Keeps the files behind a result. ``root`` is where their names start."""

    def files(self, folder: str, root: Path, paths: Iterable[Path]) -> None: ...
    def document(self, name: str, document: Mapping[str, Any]) -> str: ...


class _Failed(Exception):
    """A tool did not finish. Its step is already recorded."""


@dataclass
class Decider:
    """``tools`` has one entry for each component and ``deadline`` is a time of ``time.monotonic``.

    ``disagreements`` are the inputs of this run on which the compiled code did not do what its model
    does. Each one counts for every claim that rests on the model, also for those decided before.
    ``contradictions`` are the calls of this run in which a real function did what its description
    rules out. Each one counts for every claim, of any contract, that rests on the same description.
    ``answers`` are what the checking agent said in this run about outside functions.
    """

    inputs: Inputs
    tools: Mapping[str, Tools]
    prover: Prover
    store: Store
    meter: Meter
    prepare: Preparation
    target: Path | None
    workers: int
    deadline: float
    ask_about: AskAbout
    disagreements: tuple[ModelDisagreement, ...] = field(default=(), init=False)
    contradictions: tuple[DescriptionTests, ...] = field(default=(), init=False)
    answers: tuple[StatementCheck, ...] = field(default=(), init=False)
    _unanswered: dict[str, str] = field(default_factory=dict, init=False)
    _grounds: dict[tuple[str, int, int, int], Ground] = field(default_factory=dict, init=False)

    def decide(self) -> tuple[Case, ...]:
        """Every claim of the run, each with its one result."""
        cases = [self._case(claim) for claim in self.inputs.claims.claims]
        for case in cases:
            if why := self.inputs.unusable.get(case.claim.claim_id):
                case.route = Route.STOPPED
                leave_undecided(case, UndecidedReason.TOOL_FAILURE, why)
        self._removed([row for row in cases if row.result is None and self._may_be_removed(row)])
        repeated = repeated_claims(self.inputs.claims)
        for case in cases:
            if case.result is None:
                self._guard(case, lambda row: self._settled(row, repeated))
        # When the time runs out, this order must not favor the claims of one tool or list.
        open_ones = sorted((row for row in cases if row.result is None),
                           key=lambda row: hashlib.sha256(row.claim.claim_id.encode()).digest())
        with PublicationThreadPoolExecutor(max_workers=self.workers, thread_name_prefix="lean-proof") as pool:
            for case in open_ones:
                self._guard(case, self._examine)
                if case.result is None:
                    # Opened here, because two proof searches must not start it at the same time.
                    self.prepare(self.tools[case.contract_id].open_checker)
                    pool.submit(self._guard, case, self._prove)
        if self.disagreements or self.contradictions or self.answers:
            for case in cases:
                self._guard(case, self._reconsider)
        return tuple(cases)

    def _reconsider(self, case: Case) -> None:
        case.ground = self._current(case.ground)
        reconsider(case)

    def _current(self, ground: Ground | None) -> Ground | None:
        """The component, with what this run has learned so far."""
        differing, broken, answers = self.disagreements, self.contradictions, self.answers
        if ground is None or not (differing or broken or answers):
            return ground
        name = (ground.contract_id, len(differing), len(broken), len(answers))
        if name not in self._grounds:
            start = self.inputs.grounds[ground.contract_id]
            models, descriptions = start.state.disagreements, start.state.description_tests
            # If nobody looked for earlier ones, those of this run do not make up for it.
            known: dict[str, Any] = {
                "disagreements": None if models is None else models.and_new(differing),
                "description_tests": None if descriptions is None else and_found(descriptions, broken)}
            # Only a question without an answer is asked, so none of these replaces an earlier one.
            given = {row.subject_sha256: row for row in answers}
            self._grounds[name] = replace(start, state=replace(
                start.state, **known, checks={**start.state.checks, **given}, others={
                    other: replace(row, **known, checks={**row.checks, **given})
                    for other, row in start.state.others.items()}))
        return self._grounds[name]

    # -- what is known before anything runs

    def _case(self, claim: Claim) -> Case:
        statement, settled = self.inputs.statements.get(claim.claim_id), self.inputs.settled.get(claim.claim_id)
        about = statement.contract if statement else settled.contract if settled else None
        contract_id = about.id if about else None
        return Case(claim, contract_id, self.inputs.grounds.get(contract_id or ""), statement,
                    self.inputs.earlier(claim, contract_id), self.inputs.rounds)

    def _guard(self, case: Case, work: Callable[[Case], None]) -> None:
        try:
            work(case)
        except Exception as error:  # noqa: BLE001 - the other claims are still wanted
            text = str(error) if isinstance(error, _Failed) else f"{type(error).__name__}: {error}"
            leave_undecided(case, UndecidedReason.TOOL_FAILURE, f"The claim could not be worked through: {text}")

    def _settled(self, case: Case, repeated: frozenset[str]) -> None:
        """Take over what needs no new work."""
        if case.statement is None:
            case.route, case.result = Route.SETTLED, self.inputs.settled[case.claim.claim_id]
            return
        kept = self._kept(case, repeated)
        if kept is not None:
            case.route, case.result = Route.KEPT, kept

    def _kept(self, case: Case, repeated: frozenset[str]) -> DeterminationResult | None:
        """The earlier decision, when nothing it rests on changed."""
        upkeep, state = case.upkeep, case.ground.state if case.ground else None
        if upkeep is None or upkeep.decision.action is not UpkeepAction.KEEP or state is None or case.earlier is None:
            return None
        before = case.earlier_result(upkeep.previous)
        if before is None:
            return None
        planned = upkeep.result
        if planned is not None and planned.claim == case.claim.ref and not check_determination(
                planned, case.claim, case.statement, state):
            return planned
        return carry_forward(before, case.claim, case.statement, state, repeated, case.earlier.round_id).result

    # -- code that is gone

    @staticmethod
    def _may_be_removed(case: Case) -> bool:
        """The plan found no compiled function left. The freeze job leaves such a claim to the source search."""
        planned = case.earlier.upkeep(case.claim) if case.earlier else None
        return case.statement is None and planned is not None and planned.decision.action is UpkeepAction.REMOVED

    def _removed(self, cases: Sequence[Case]) -> None:
        """Search the source once for each inventory that still had the code of some claims."""
        groups: dict[str, list[tuple[Case, SnapshotInventory]]] = defaultdict(list)
        for case in cases:
            case.route = Route.REMOVED
            self._guard(case, lambda row: self._group(groups, row))
        for number, rows in enumerate((groups[key] for key in sorted(groups)), 1):
            try:
                self.prepare(lambda rows=rows, number=number: self._search_source(rows, f"source-search/{number:02d}"))
            except Exception as error:  # noqa: BLE001 - only these claims depend on it
                for case, _ in rows:
                    leave_undecided(case, UndecidedReason.TOOL_FAILURE,
                                    f"The source could not be searched: {type(error).__name__}: {error}")

    def _group(self, groups: dict[str, list[tuple[Case, SnapshotInventory]]], case: Case) -> None:
        """Every build of the target counts, so the code may be missing from one and not be gone."""
        inventory = _last_inventory(case)
        if why := self._left_in_a_build(set(case.upkeep_anywhere.followed.functions), inventory):
            leave_undecided(case, UndecidedReason.CODE_NOT_TRACEABLE, why)
        else:
            groups[inventory.ref.sha256].append((case, inventory))

    def _left_in_a_build(self, functions: set[str], last: SnapshotInventory) -> str | None:
        """Which build has the functions now or had them and was not measured again."""
        had = {row.build_profile for earlier in self.inputs.rounds for row in earlier.bundle.inventories
               if any(function.key in functions for function in row.functions)} | {last.build_profile}
        for profile in sorted(had - self.inputs.builds.keys()):
            return f"This run has no function inventory of build profile {profile}, which had the claimed code."
        for profile, graph in sorted(self.inputs.builds.items()):
            if not functions.isdisjoint(graph.rows):
                return f"The claimed code is gone from {last.build_profile}, but build profile {profile} has it."
        return None

    def _search_source(self, rows: Sequence[tuple[Case, SnapshotInventory]], folder: str) -> None:
        if self.target is None:
            raise LookupError("this run has no source tree")
        old = CallGraph(rows[0][1])
        new = self.inputs.builds[old.inventory.build_profile]
        names = [{source_name(old.rows[key]) for key in case.upkeep_anywhere.followed.functions} for case, _ in rows]
        files = TargetFiles(self.target)
        found = find_definitions((name for row in names for name in row if name is not None), files,
                                 before=old.inventory, after=new.inventory)
        log = self.store.document(f"{folder}/search.json", _search_log(found, files.links))
        for (case, _), wanted in zip(rows, names, strict=True):
            self._guard(case, lambda row, wanted=wanted: _decide_removal(row, found.remaining(wanted), old, new, log,
                                                                         folder))

    # -- a failing input

    def _step(self, case: Case, kind: StepKind, folder: str, work: Callable[[], T],
              read: Callable[[T], tuple[StepResult, str]]) -> T:
        """Do one thing for a claim and record what it cost, also when it fails."""
        value, step = self.meter.step(kind, folder, work, read)
        case.steps.append(step)
        if value is None:
            raise _Failed(f"{kind.value}: {step.detail}")
        return value

    def _examine(self, case: Case) -> None:
        """Everything short of a proof. The case has no result afterwards only when a proof is wanted."""
        case.ground = self._current(case.ground)
        claim, statement, ground = case.claim, case.statement, case.ground
        case.obstacles = refutation_obstacles(claim, statement, ground.state)
        if (not_covered(claim, statement, ground.state)
                or any(row.reason in _NO_ANSWER_POSSIBLE for row in case.obstacles)):
            case.route = Route.STOPPED
            stop_at_obstacles(case)
            return
        entries = entries_for(statement, ground)
        if case.obstacles and not entries.accepted:
            case.route = Route.STOPPED
            stop_at_obstacles(case, f"\nNo failing input was looked for either: {entries.text}")
            return
        if time.monotonic() > self.deadline:
            leave_undecided(case, UndecidedReason.NOT_REACHED, "The time for this job ended before this claim.")
            return
        tools, folder = self.tools[case.contract_id], claim_folder(ground, claim)
        self.prepare(tools.open_search)
        case.found = found = self._step(
            case, StepKind.COUNTEREXAMPLE, f"{folder}/search",
            lambda: tools.search(claim, statement, entries.rendered), _read_search)
        self._keep_files(f"{folder}/search", found.files)
        self.disagreements += _seen_to_differ(case, found)
        self.contradictions += _seen_to_break(case, found, tools, self.contradictions)
        case.ground = self._current(case.ground)
        self._after_search(case, found, entries, folder)
        if case.result is not None:
            return
        tried = self._step(case, StepKind.SENSITIVITY, f"{folder}/sensitivity",
                           lambda: tools.sensitivity(claim, statement), _read_sensitivity)
        self._keep_files(f"{folder}/sensitivity", tried.files)
        case.sensitivity, case.versions = tried.check, version_evidence(found, tried)
        if tried.check is None or any(row.sensitivity is None for row in case.versions):
            leave_undecided(case, UndecidedReason.SENSITIVITY_NOT_SHOWN,
                            "No proof was looked for, because the statement was not shown to fail on any changed "
                            f"copy of the code in which the claimed issue is real. {_read_sensitivity(tried)[1]}")

    def _after_search(self, case: Case, found: SearchResult, entries: Entries, folder: str) -> None:
        also = f"\n{obstacle_text(case)}" if case.obstacles else ""
        if found.reason:
            modeled = not not_modeled(found.reason)
            leave_undecided(
                case, UndecidedReason.TOOL_FAILURE if modeled else UndecidedReason.FUNCTION_NOT_MODELED,
                (f"No inputs could be tried: {found.reason}" if modeled else
                 f"No inputs could be tried, because the function uses code outside the model. {found.reason}") + also)
        elif case.failing_input is not None:
            self._confirm(case, f"{folder}/outside-answers")
        elif found.disagreements:
            leave_undecided(case, UndecidedReason.CORRESPONDENCE_DISAGREES,
                            "On allowed inputs the compiled code did something else than the model, so a proof about "
                            f"the model would not count: {'; '.join(found.disagreements[:5])}{also}",
                            case.statement.function_id)
        elif case.obstacles:
            stop_at_obstacles(case, f"\nA failing input was looked for and not found. {_read_search(found)[1]}")
        elif found.assumptions is not Assumptions.SATISFIED:
            leave_undecided(case, UndecidedReason.ASSUMPTIONS_NOT_SATISFIABLE,
                            "No proof was looked for, because no input was seen that meets the assumptions and reaches "
                            f"what the statement is about. {_read_search(found)[1]}")
        elif found.unset:
            leave_undecided(case, UndecidedReason.NO_PROOF_OR_COUNTEREXAMPLE,
                            "No proof was looked for, because the statement is false when bytes that nobody has set "
                            f"are read. That is no failure of the code. {found.unset}")
        elif against := model_obstacles(case.statement, case.ground.state):
            leave_undecided(case, against[0].reason, "No proof was looked for, because "
                            f"{'; '.join(row.text for row in against)}\n{_read_search(found)[1]}", against[0].subject)
        elif found.compared == 0:
            leave_undecided(case, UndecidedReason.INPUTS_NOT_COMPARED,
                            "No proof was looked for, because on no allowed input could the compiled code be compared "
                            f"with the model. {_read_search(found)[1]}", case.statement.function_id)

    def _confirm(self, case: Case, folder: str) -> None:
        """Confirm the claim, and ask first about outside answers if nothing else is in the way."""
        confirm(case)
        if not _waits_for_an_answer(case):
            return
        scripted = case.failing_input.native.scripted
        late = self._ask(case, scripted, folder)
        case.ground, case.result = self._current(case.ground), None
        confirm(case)
        answered = case.ground.state.checks
        open_ones = [row for row in scripted if row.content_sha256 not in answered]
        if not (open_ones and _waits_for_an_answer(case)) or any(
                answered[row.content_sha256].answer is not CheckAnswer.YES for row in scripted if row not in open_ones):
            return
        start = "A failing input was found, but it depends on what an outside function answered, and "
        if late:
            leave_undecided(case, UndecidedReason.NOT_REACHED,
                            f"{start}the time for this job ended before the checking agent was asked whether "
                            f"{open_ones[0].symbol} can answer that.")
        else:
            leave_undecided(case, UndecidedReason.TOOL_FAILURE,
                            f"{start}the checking agent did not say whether {open_ones[0].symbol} can answer that: "
                            f"{self._unanswered[open_ones[0].content_sha256]}")

    def _ask(self, case: Case, scripted: Sequence[ScriptedAnswer], folder: str) -> bool:
        """Ask about each answer that nobody was asked about yet. Returns whether the time ended first."""
        known = case.ground.state.checks
        for number, row in enumerate(scripted, 1):
            key = row.content_sha256
            if key in known or key in self._unanswered:
                continue
            if time.monotonic() > self.deadline:
                return True
            place = f"{folder}/{number:02d}"
            reply = self.ask_about(row, case.ground.state.graph, place)
            if reply.check is None:
                self._unanswered[key] = reply.problem or "no reason was given"
                result, text = StepResult.FAILED, self._unanswered[key]
            else:
                self.answers += (reply.check,)
                result = StepResult.FOUND if reply.check.answer is CheckAnswer.YES else StepResult.NOT_FOUND
                text = f"{reply.check.answer.value}: {reply.check.reason}"
            case.steps.append(Step(StepKind.OUTSIDE_ANSWER, result, printable(f"{row.answer_id}: {text}", 20_000),
                                   reply.cost, LeanUse(), place))
        return False

    def _keep_files(self, folder: str, files: Sequence[Path]) -> None:
        if files:
            self.store.files(folder, common_folder(files), files)

    # -- a proof

    def _prove(self, case: Case) -> None:
        case.ground = self._current(case.ground)
        if against := model_obstacles(case.statement, case.ground.state):
            leave_undecided(case, against[0].reason, "No proof was looked for, because "
                            f"{'; '.join(row.text for row in against)}", against[0].subject)
            return
        folder = f"{claim_folder(case.ground, case.claim)}/proof"
        known = _earlier_proofs(case)
        attempt = self.prover(case.ground, case.statement, known, folder, self.deadline)
        case.steps.extend(attempt.steps)
        last = attempt.steps[-1]
        if attempt.evidence is not None:
            case.route = Route.RECHECKED if known and last.kind is StepKind.RERUN else case.route
            case.proof = attempt.evidence
            refute(case)
            return
        if last.result is StepResult.NOT_RUN:
            reason = (UndecidedReason.RESOURCE_LIMIT if any(row.tries for row in attempt.steps) else
                      UndecidedReason.NOT_REACHED)
        else:
            reason = (UndecidedReason.TOOL_FAILURE if last.result is StepResult.FAILED else
                      UndecidedReason.NO_PROOF_OR_COUNTEREXAMPLE)
        leave_undecided(case, reason, f"No failing input and no proof was found. {last.detail}")


@dataclass(frozen=True, slots=True)
class Entries:
    """The entry functions that lead to a function: those whose input limits were accepted, and the others."""

    accepted: tuple[str, ...]
    refused: tuple[str, ...]
    rendered: tuple[tuple[str, LeanStatement], ...]

    @property
    def text(self) -> str:
        return (f"the independent check did not accept the input limits of {', '.join(self.refused)}" if self.refused
                else "no entry function that something is known to call leads to this function")


def entries_for(statement: FrozenProposition, ground: Ground) -> Entries:
    """Where the program may be entered to reach a statement's function."""
    contract, manifest, graph = (ground.component.contract, ground.component.manifest, ground.component.graph)
    functions = {row.function_id: row for row in manifest.functions}
    reaching = graph.affected_by([row.key for name in statement.stated_functions
                                  if (row := functions.get(name)) is not None and row.key in graph.rows])
    accepted, refused, rendered = [], [], []
    for scoped in contract.functions:
        name = scoped.function_id
        if (scoped.role is not FunctionRole.ENTRY or name not in functions or functions[name].key not in reaching
                or not has_known_caller(name, contract, manifest, graph)):
            continue
        answer = ground.state.check(CheckSubject.INPUT_LIMITS, input_limits_sha256(name, contract, manifest, graph))
        if answer is None or answer.answer is not CheckAnswer.YES:
            refused.append(name)
            continue
        accepted.append(name)
        if name != statement.function_id and (text := _entry_statement(name, contract, ground)) is not None:
            rendered.append((name, text))
    return Entries(tuple(accepted), tuple(refused), tuple(rendered))


def _entry_statement(name: str, contract: ComponentContract, ground: Ground) -> LeanStatement | None:
    """When an entry function may be called, as Lean. Not every one can be written down."""
    manifest = ground.component.manifest
    try:
        return render_statement(read_question(
            Property(PropertyTemplate.NO_UNDEFINED_BEHAVIOR), manifest.function(name), contract, manifest))
    except NotRendered:
        return None


def not_modeled(reason: str) -> bool:
    """Whether the search says that the function needs code outside its model. Trying again does not help."""
    return reason.startswith("not modeled")


def _waits_for_an_answer(case: Case) -> bool:
    return case.result is not None and case.result.undecided_reason is UndecidedReason.OUTSIDE_ANSWER_NOT_SUPPORTED


def claim_folder(ground: Ground, claim: Claim) -> str:
    return f"{ground.folder}/claims/{hashlib.sha256(claim.claim_id.encode()).hexdigest()[:16]}"


def common_folder(files: Sequence[Path]) -> Path:
    first = files[0].parent
    return next(folder for folder in (first, *first.parents) if all(row.is_relative_to(folder) for row in files))


def _last_inventory(case: Case) -> SnapshotInventory:
    bundle, wanted = case.earlier.bundle, case.upkeep_anywhere.inventory
    for row in (*bundle.inventories, *bundle.kept_inventories):
        if row.ref == wanted:
            return row
    raise LookupError("the last inventory that had this code was not kept")


def _search_log(found: SourceSearch, links: int) -> dict[str, Any]:
    return {"names": list(found.names), "files": found.files, "links": links, "unreadable": list(found.unreadable),
            "definitions": [{name: getattr(row, name) for name in row.__dataclass_fields__}
                            for row in found.definitions],
            "mentions": [list(row) for row in found.mentions]}


def _decide_removal(case: Case, remaining: int | None, old: CallGraph, new: CallGraph, log_sha256: str,
                    folder: str) -> None:
    """Call the code removed only when no definition of it is left anywhere in the source."""
    found = StepResult.NOT_FOUND if remaining == 0 else StepResult.FOUND if remaining else StepResult.FAILED
    text = {StepResult.NOT_FOUND: "No definition of the claimed functions is left in the source.",
            StepResult.FOUND: f"{remaining} definitions that may be the claimed code are still in the source, "
                              "although no compiled unit contains them.",
            StepResult.FAILED: "The source could not be searched completely for the claimed functions."}[found]
    case.steps.append(Step(StepKind.SOURCE_SEARCH, found, text, Cost(cost_microusd=0), LeanUse(), folder))
    if found is not StepResult.NOT_FOUND:
        leave_undecided(case, UndecidedReason.CODE_NOT_TRACEABLE, text)
        return
    followed = case.upkeep_anywhere.followed
    result = code_removed(case.claim, removal_evidence(
        followed, old, new, definitions_in_source=0, search_log_sha256=log_sha256), case.cost)
    result = follow_on(result, case.previous, "The code is gone from the compiled units and from the source.")
    problems = check_removal(result, case.claim, old, new)
    if problems:
        leave_undecided(case, UndecidedReason.CODE_NOT_TRACEABLE, "The removal is not shown: " + "; ".join(problems))
    else:
        case.result = result


def _read_search(found: SearchResult) -> tuple[StepResult, str]:
    if found.reason:
        return StepResult.FAILED, f"The inputs could not be tried: {found.reason}"
    text = (f"{found.cases} inputs tried, {found.allowed} allowed, {found.failing} failed. "
            f"Assumptions: {found.assumptions.value.replace('_', ' ')}.")
    if found.unanswered:
        counts = sorted(found.unanswered.items())
        text += " Without an answer: " + ", ".join(f"{count} {name}" for name, count in counts)
    if found.not_compared:
        text += (f" On {sum(found.not_compared.values())} the compiled code could not be compared with the model: "
                 + "; ".join(f"{why} ({count})" for why, count in sorted(found.not_compared.items())) + ".")
    if found.entry_notes:
        text += " Not replayed from an entry function: " + "; ".join(found.entry_notes)
    if found.unset:
        text += " On at least one more the statement is false only because it reads bytes that the input leaves unset."
    if found.disagreements:
        text += f" The compiled code disagreed with the model on {len(found.disagreements)} inputs."
    if found.contradictions:
        text += " Real functions did what their descriptions rule out: " + "; ".join(
            f"{row.assumption_id} ({row.clause}): {printable(row.seen, 300)}" for row in found.contradictions[:5]) + "."
    if found.unmatched:
        text += (f" On {len(found.unmatched)} inputs whose result the language leaves open, the compiled code did "
                 "something else than every tried run of the model.")
    usable = found.counterexample is not None and found.counterexample.satisfies_preconditions
    return StepResult.FOUND if usable else StepResult.NOT_FOUND, text


def _read_sensitivity(tried: SensitivityResult) -> tuple[StepResult, str]:
    lines = [f"{row.edit.path}:{row.edit.line}: {row.edit.what}: {row.result}" for row in tried.attempts]
    missing = [name for name, check in tried.versions.items() if check is None]
    text = f"{len(lines)} changed copies of the code tried."
    if tried.check is not None and missing:
        text += f" None of them fails in {', '.join(missing)}, which was compiled differently."
    return (StepResult.FOUND if tried.check and not missing else StepResult.NOT_FOUND), (
        text + "".join(f"\n{line}" for line in lines))


def _seen_to_differ(case: Case, found: SearchResult) -> tuple[ModelDisagreement, ...]:
    """What a search saw of wrong models, as records. Of an input that it did not keep only the text is left."""
    state, rows = case.ground.state, []
    for kind, texts in ((DisagreementKind.DIFFERS, found.disagreements),
                        (DisagreementKind.NO_MATCHING_RUN, found.unmatched)):
        kept = [(row.function_id, row.seen, row.line, row.log_sha256) for row in found.differences if row.kind is kind]
        rows.extend((kind, *row) for row in kept or [(case.statement.function_id, text, None, None)
                                                     for text in texts[:1]])
    return tuple(model_disagreement(
        kind, name, state.manifest, state.graph, test_sha256=state.native_environment_sha256, seen=printable(seen),
        claim=case.claim.ref, case=line, log_sha256=log) for kind, name, seen, line, log in rows)


def _seen_to_break(case: Case, found: SearchResult, tools: Tools,
                   known: Iterable[DescriptionTests]) -> tuple[DescriptionTests, ...]:
    """What a search saw of wrong descriptions, as records. ``known`` are those of this run, which are not repeated."""
    if not found.contradictions:
        return ()
    state, rows = case.ground.state, []
    described = checkable_descriptions(state.contract, state.manifest)
    seen = {(row.basis, item.clause) for row in known for item in row.contradictions}
    for call in found.contradictions:
        fact, record = described[call.assumption_id], state.correspondences.get(call.function_id)
        basis = basis_of(fact, state.contract, record) if record is not None else DescriptionBasis(
            description_sha256(fact, state.contract), state.contract.contract_id, call.function_id, None,
            state.native_environment_sha256)
        if (basis, call.clause) in seen:
            continue
        seen.add((basis, call.clause))
        name = canonical_json_sha256(["search", plain(basis), call.assumption_id, call.clause, call.log_sha256])
        rows.append(DescriptionTests(
            f"tests:{name}", state.manifest.snapshot, DocumentRef(fact.assumption_id, fact.content_sha256),
            tools.native_build(call), _GENERATOR, call.seed, 1, 0,
            (Contradiction(call.function_id, _case_text(call.line), call.call, call.clause, printable(call.seen, 2000)),),
            None, call.log_sha256, Cost(cost_microusd=0), basis=basis))
    return tuple(rows)


def _case_text(line: str) -> str:
    """The input as the native test program reads it, so that a later comparison can run it again."""
    return line if len(line) <= _LONGEST_CASE else f"an input of {len(line)} characters, which is too long to be kept"


def _earlier_proofs(case: Case) -> tuple[KnownProof, ...]:
    """Proofs that earlier rounds had accepted for this claim, also those of an older statement."""
    upkeep = case.upkeep
    if upkeep is None or case.earlier is None:
        return ()
    found, statements = {}, {row.ref: row.statement_sha256 for row in case.earlier.bundle.propositions}
    for link in (upkeep.evidence, upkeep.previous):
        result = case.earlier_result(link)
        if result is not None and result.proof is not None:
            known = KnownProof.of(result.proof, case.earlier.bundle.sources, statements.get(result.proposition))
            if known is not None:
                found[result.proof.source_sha256s] = known
    return tuple(found.values())
