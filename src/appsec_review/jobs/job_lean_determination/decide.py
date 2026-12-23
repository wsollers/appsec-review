"""Works through the claims: what the last round settled, a failing input, and then a proof.

One claim never stops another. Whatever goes wrong with a claim is recorded in its own result.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import time
from typing import Any, Protocol, TypeVar

from appsec_review.jobs.job_lean_claim_intake.current_code import TargetFiles
from appsec_review.jobs.job_lean_proposition_freeze.records import printable
from appsec_review.lean.determination.acceptance import (
    check_determination,
    check_removal,
    code_removed,
    refutation_obstacles,
)
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.counterexample import Assumptions, SearchResult, SensitivityResult
from appsec_review.lean.determination.identity import Cost
from appsec_review.lean.determination.inventory import CallGraph, SnapshotInventory
from appsec_review.lean.determination.proposition import FrozenProposition, LeanStatement, Property
from appsec_review.lean.determination.render import NotRendered, read_question, render_statement
from appsec_review.lean.determination.result import DeterminationResult, ProofEvidence
from appsec_review.lean.determination.reuse import carry_forward, follow_on, repeated_claims
from appsec_review.lean.determination.source_search import SourceSearch, find_definitions, source_name
from appsec_review.lean.determination.statement_check import has_known_caller, input_limits_sha256
from appsec_review.lean.determination.tracing import removal_evidence
from appsec_review.lean.determination.upkeep import UpkeepAction
from appsec_review.lean.determination.vocabulary import (
    CheckAnswer,
    CheckSubject,
    FunctionRole,
    PropertyTemplate,
    UndecidedReason,
)
from appsec_review.storage.shared import PublicationThreadPoolExecutor

from .inputs import Ground, Inputs, contract_of, round_id_of
from .measure import Meter
from .outcome import Case, confirm, leave_undecided, refute, stop_at_obstacles
from .records import LeanUse, Route, Step, StepKind, StepResult

T = TypeVar("T")


class Tools(Protocol):
    """What ``ComponentTools`` offers to the search for an input."""

    def open_search(self) -> None: ...
    def open_checker(self) -> None: ...
    def search(self, claim: Claim, proposition: FrozenProposition,
               entries: Iterable[tuple[str, LeanStatement]]) -> SearchResult: ...
    def sensitivity(self, claim: Claim, proposition: FrozenProposition) -> SensitivityResult: ...


class Prover(Protocol):
    """Looks for a proof of one statement. The steps say what was tried and what it cost.

    ``known`` are earlier proofs of the same statement, as source text. They are only a place to start.
    """

    def __call__(self, ground: Ground, statement: FrozenProposition, known: Sequence[bytes], folder: str,
                 deadline: float) -> tuple[ProofEvidence | None, list[Step]]: ...


class Store(Protocol):
    """Keeps the files behind a result. ``root`` is where their names start."""

    def files(self, folder: str, root: Path, paths: Iterable[Path]) -> None: ...
    def document(self, name: str, document: Mapping[str, Any]) -> str: ...


class _Failed(Exception):
    """A tool did not finish. Its step is already recorded."""


@dataclass
class Decider:
    """``tools`` has one entry for each component and ``deadline`` is a time of ``time.monotonic``."""

    inputs: Inputs
    tools: Mapping[str, Tools]
    prover: Prover
    store: Store
    meter: Meter
    target: Path | None
    workers: int
    deadline: float
    preparation: list[tuple[Cost, LeanUse]] = field(default_factory=list)

    def decide(self) -> tuple[Case, ...]:
        """Every claim of the run, each with its one result."""
        cases = [self._case(claim) for claim in self.inputs.claims.claims]
        self._removed([row for row in cases if self._may_be_removed(row)])
        repeated = repeated_claims(self.inputs.claims)
        for case in cases:
            if case.result is None:
                self._guard(case, lambda row: self._settled(row, repeated))
        open_ones = [row for row in cases if row.result is None]
        for contract_id in sorted({row.contract_id for row in open_ones if row.contract_id}):
            self.prepare(self.tools[contract_id].open_search)
            self.prepare(self.tools[contract_id].open_checker)
        with PublicationThreadPoolExecutor(max_workers=self.workers, thread_name_prefix="lean-proof") as pool:
            for case in open_ones:
                self._guard(case, self._examine)
                if case.result is None:
                    pool.submit(self._guard, case, self._prove)
        return tuple(cases)

    def prepare(self, work: Callable[[], None]) -> None:
        """Do something for all claims of a component, at nobody's cost in particular."""
        with self.meter.measure() as use:
            work()
        self.preparation.append((use.cost, use.lean_use))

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
        """The earlier decision, when nothing it rests on changed. One that ran out of time is not kept."""
        upkeep, state = case.upkeep, case.ground.state if case.ground else None
        if upkeep is None or upkeep.decision.action is not UpkeepAction.KEEP or state is None or case.earlier is None:
            return None
        before = case.earlier_result(upkeep.previous)
        if before is None or before.undecided_reason is UndecidedReason.RESOURCE_LIMIT:
            return None
        planned = upkeep.result
        if planned is not None and planned.claim == case.claim.ref and not check_determination(
                planned, case.claim, case.statement, state):
            return planned
        return carry_forward(before, case.claim, case.statement, state, repeated, round_id_of(case.earlier)).result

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
            self._guard(case, lambda row: _add(groups, row))
        for number, rows in enumerate((groups[key] for key in sorted(groups)), 1):
            try:
                self.prepare(lambda rows=rows, number=number: self._search_source(rows, f"source-search/{number:02d}"))
            except Exception as error:  # noqa: BLE001 - only these claims depend on it
                for case, _ in rows:
                    leave_undecided(case, UndecidedReason.TOOL_FAILURE,
                                    f"The source could not be searched: {type(error).__name__}: {error}")

    def _search_source(self, rows: Sequence[tuple[Case, SnapshotInventory]], folder: str) -> None:
        if self.target is None:
            raise LookupError("this run has no source tree")
        old, new = CallGraph(rows[0][1]), self.inputs.grounds[_earlier_contract(rows[0][0])].component.graph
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
        problem, value = None, None
        with self.meter.measure() as use:
            try:
                value = work()
            except Exception as error:  # noqa: BLE001 - it is recorded with the claim
                problem = f"{type(error).__name__}: {error}"
        result, detail = (StepResult.FAILED, problem) if problem is not None else read(value)
        case.steps.append(Step(kind, result, printable(detail, 20_000), use.cost, use.lean_use, folder))
        if problem is not None:
            raise _Failed(f"{kind.value}: {problem}")
        return value

    def _examine(self, case: Case) -> None:
        """Everything short of a proof. The case has no result afterwards only when a proof is wanted."""
        claim, statement, ground = case.claim, case.statement, case.ground
        case.obstacles = refutation_obstacles(claim, statement, ground.state)
        if any(row.reason is UndecidedReason.STATEMENT_NOT_ACCEPTED for row in case.obstacles):
            case.route = Route.STOPPED
            stop_at_obstacles(case)
            return
        entries = entries_for(statement, ground)
        if case.obstacles and not entries.accepted:
            case.route = Route.STOPPED
            stop_at_obstacles(case, f"\nNo failing input was looked for either: {entries.text}")
            return
        if time.monotonic() > self.deadline:
            leave_undecided(case, UndecidedReason.RESOURCE_LIMIT, "The time for this job ended before this claim.")
            return
        tools, folder = self.tools[case.contract_id], claim_folder(ground, claim)
        case.found = found = self._step(
            case, StepKind.COUNTEREXAMPLE, f"{folder}/search",
            lambda: tools.search(claim, statement, entries.rendered), _read_search)
        self._keep_files(f"{folder}/search", found.files)
        self._after_search(case, found, entries)
        if case.result is not None:
            return
        tried = self._step(case, StepKind.SENSITIVITY, f"{folder}/sensitivity",
                           lambda: tools.sensitivity(claim, statement), _read_sensitivity)
        self._keep_files(f"{folder}/sensitivity", tried.files)
        case.sensitivity = tried.check
        if tried.check is None:
            leave_undecided(case, UndecidedReason.SENSITIVITY_NOT_SHOWN,
                            "No proof was looked for, because the statement was not shown to fail on any changed "
                            f"copy of the code in which the claimed issue is real. {_read_sensitivity(tried)[1]}")

    def _after_search(self, case: Case, found: SearchResult, entries: Entries) -> None:
        if found.reason:
            modeled = found.reason != "not modeled"
            leave_undecided(
                case, UndecidedReason.TOOL_FAILURE if modeled else UndecidedReason.FUNCTION_NOT_MODELED,
                f"No inputs could be tried: {found.reason}" if modeled else
                "No inputs could be tried, because the function uses code outside the model.")
        elif case.failing_input is not None:
            confirm(case)
        elif found.disagreements:
            leave_undecided(case, UndecidedReason.CORRESPONDENCE_DISAGREES,
                            "On allowed inputs the compiled code did something else than the model, so a proof about "
                            f"the model would not count: {'; '.join(found.disagreements[:5])}",
                            case.statement.function_id)
        elif case.obstacles:
            stop_at_obstacles(case, f"\nA failing input was looked for and not found. {_read_search(found)[1]}")
        elif found.assumptions is not Assumptions.SATISFIED:
            leave_undecided(case, UndecidedReason.ASSUMPTIONS_NOT_SATISFIABLE,
                            "No proof was looked for, because no input was seen that meets the assumptions and reaches "
                            f"what the statement is about. {_read_search(found)[1]}")

    def _keep_files(self, folder: str, files: Sequence[Path]) -> None:
        if files:
            self.store.files(folder, _common_folder(files), files)

    # -- a proof

    def _prove(self, case: Case) -> None:
        folder = f"{claim_folder(case.ground, case.claim)}/proof"
        evidence, steps = self.prover(case.ground, case.statement, _earlier_proofs(case), folder, self.deadline)
        case.steps.extend(steps)
        if evidence is not None:
            case.proof = evidence
            refute(case)
            return
        last = steps[-1]
        reason = {StepResult.FAILED: UndecidedReason.TOOL_FAILURE, StepResult.NOT_RUN: UndecidedReason.RESOURCE_LIMIT
                  }.get(last.result, UndecidedReason.NO_PROOF_OR_COUNTEREXAMPLE)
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


def claim_folder(ground: Ground, claim: Claim) -> str:
    return f"{ground.folder}/claims/{hashlib.sha256(claim.claim_id.encode()).hexdigest()[:16]}"


def _common_folder(files: Sequence[Path]) -> Path:
    first = files[0].parent
    return next(folder for folder in (first, *first.parents) if all(row.is_relative_to(folder) for row in files))


def _add(groups: dict[str, list[tuple[Case, SnapshotInventory]]], case: Case) -> None:
    inventory = _last_inventory(case)
    groups[inventory.ref.sha256].append((case, inventory))


def _earlier_contract(case: Case) -> str:
    return contract_of(case.earlier) or ""


def _last_inventory(case: Case) -> SnapshotInventory:
    bundle, wanted = case.earlier.bundle, case.upkeep_anywhere.inventory
    for row in (bundle.inventory, *bundle.kept_inventories):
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
    if found.entry_notes:
        text += " Not replayed from an entry function: " + "; ".join(found.entry_notes)
    if found.disagreements:
        text += f" The compiled code disagreed with the model on {len(found.disagreements)} inputs."
    usable = found.counterexample is not None and found.counterexample.satisfies_preconditions
    return StepResult.FOUND if usable else StepResult.NOT_FOUND, text


def _read_sensitivity(tried: SensitivityResult) -> tuple[StepResult, str]:
    lines = [f"{row.edit.path}:{row.edit.line}: {row.edit.what}: {row.result}" for row in tried.attempts]
    return (StepResult.FOUND if tried.check else StepResult.NOT_FOUND), (
        f"{len(lines)} changed copies of the code tried." + "".join(f"\n{line}" for line in lines))


def _earlier_proofs(case: Case) -> tuple[bytes, ...]:
    """Proofs that earlier rounds had accepted for the same statement, newest decision first."""
    upkeep = case.upkeep
    if upkeep is None or case.earlier is None:
        return ()
    found = {}
    for link in (upkeep.evidence, upkeep.previous):
        result = case.earlier_result(link)
        if result is not None and result.proof is not None:
            source = case.earlier.bundle.sources.get(result.proof.proof_source_sha256)
            if source is not None:
                found[result.proof.proof_source_sha256] = source
    return tuple(found.values())
