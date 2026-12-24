"""Ask an independent model whether each frozen statement says what its finding claims.

It runs before anything searches for a proof. A no or cannot tell is a normal answer: it leaves the
finding undecided, and the job succeeds.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

from appsec_review.guidance.compose import pin_bundle
from appsec_review.inference import Infer, infer as default_infer
from appsec_review.interchange import GapCode, ProducerStatus, producer_gap
from appsec_review.jobs.artifacts import (
    LEAN_CLAIM_SET,
    LEAN_COMPONENT_CONTRACT,
    LEAN_FROZEN_PROPOSITION,
    LEAN_GENERATED_SOURCES,
    LEAN_MODEL_MANIFEST,
    LEAN_OBJECT_ACCESS,
    LEAN_SNAPSHOT_INVENTORY,
    LEAN_STATEMENT_CHECK,
    LEAN_STATEMENT_CHECK_REQUEST,
    LEAN_STATEMENT_CHECK_RESPONSE,
    LEAN_STATEMENT_CHECK_ROUND_ITEMS,
    LEAN_THREAD_ACCESS,
)
from appsec_review.jobs.job_lean_proposition_freeze.inputs import (
    Component,
    EarlierRound,
    load_claims,
    load_contracts,
    load_rounds,
)
from appsec_review.jobs.lean_code import lean_code_identity
from appsec_review.jobs.lean_sources import generated_sources
from appsec_review.lean.asking import recorded
from appsec_review.lean.determination.claims import Claim, ClaimSet
from appsec_review.lean.determination.identity import Agent, Cost, DocumentRef
from appsec_review.lean.determination.inventory import CODE_DEPENDENCIES, CallGraph, SnapshotInventory
from appsec_review.lean.determination.model import ModelManifest
from appsec_review.lean.determination.object_access import ObjectAccess
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.rounds import RoundItem
from appsec_review.lean.determination.statement_check import (
    StatementCheck,
    StatementCheckRequest,
    checking_agents,
)
from appsec_review.lean.determination.thread_access import ThreadAccess
from appsec_review.lean.determination.tracing import TraceStatus
from appsec_review.lean.determination.vocabulary import (
    CheckAnswer,
    CheckSubject,
    DependencyKind,
    Disposition,
    ItemKind,
)
from appsec_review.runtime import (
    DispatchClass,
    Job,
    JobContext,
    TargetAccess,
    Unit,
    UnitContext,
    UnitExecutor,
)
from appsec_review.storage.atomic import canonical_json_sha256

from .answers import Answers, Kept, Written, answer_all, check_file, reply_files
from .asking import RESPONSE_SCHEMA, Checker, Reply, Task
from .failure_classes import configured as failure_reader
from .questions import Component as Asked, Questions, questions_for
from .records import QuestionResult, QuestionRow, StatementCheckRoundItems, item_name
from .settings import JOB_ID, StatementCheckSettings
from .sources import Code, SourceFiles

ROOT = Path(__file__).resolve().parents[4]
# The freeze job also publishes its round items and its model calls. Both hold the reasoning of the
# agent that wrote the statements, so they must never be added here.
CONSUMES = (LEAN_CLAIM_SET, LEAN_FROZEN_PROPOSITION, LEAN_COMPONENT_CONTRACT, LEAN_MODEL_MANIFEST,
            LEAN_SNAPSHOT_INVENTORY, LEAN_GENERATED_SOURCES, LEAN_OBJECT_ACCESS, LEAN_THREAD_ACCESS)
PRODUCES = (LEAN_STATEMENT_CHECK, LEAN_STATEMENT_CHECK_REQUEST, LEAN_STATEMENT_CHECK_RESPONSE,
            LEAN_STATEMENT_CHECK_ROUND_ITEMS)
TOPOLOGY = {"check": ("statement_questions",)}
UNIT_ID = "check.statement_questions"
_BY_NAME = {row.name: row for row in PRODUCES}
_NOTHING = Cost(cost_microusd=0)
_NO_ACCESS = ("provider_error", "timeout")


def _validate_input(context: JobContext, _result: Mapping[str, Any] | None) -> None:
    if not StatementCheckSettings.from_mapping(context.config.settings).enabled:
        raise ValueError(f"{JOB_ID} is disabled")
    if {name: tuple(step.tasks) for name, step in context.config.steps.items()} != TOPOLOGY:
        raise ValueError(f"{JOB_ID} task configuration mismatch")


@dataclass(frozen=True, slots=True)
class _Checked:
    """One modeled component with the questions about its statements."""

    component: Component
    questions: Questions


def _components(job: JobContext) -> tuple[Component, ...]:
    contracts = {row.ref: row for row in load_contracts(job)}
    inventories = {row.ref: row for row in (
        SnapshotInventory.from_mapping(item.read_json()) for item in job.inputs(LEAN_SNAPSHOT_INVENTORY))}
    found: dict[str, Component] = {}
    for manifest in (ModelManifest.from_mapping(row.read_json()) for row in job.inputs(LEAN_MODEL_MANIFEST)):
        contract = contracts.get(manifest.contract)
        if contract is None:
            raise ValueError(f"model {manifest.manifest_id} belongs to no published component contract")
        if manifest.inventory not in inventories:
            raise ValueError(f"the inventory of model {manifest.manifest_id} was not published")
        if contract.contract_id in found:
            raise ValueError(f"{contract.contract_id} has more than one model")
        found[contract.contract_id] = Component(contract, manifest, CallGraph(inventories[manifest.inventory]), {})
    return tuple(found[key] for key in sorted(found))


def _questions(job: JobContext, settings: StatementCheckSettings, components: tuple[Component, ...],
               claims: ClaimSet) -> tuple[_Checked, ...]:
    statements: dict[str, list[FrozenProposition]] = {row.contract.contract_id: [] for row in components}
    for item in job.inputs(LEAN_FROZEN_PROPOSITION):
        proposition = FrozenProposition.from_mapping(item.read_json())
        if proposition.contract.id not in statements:
            raise ValueError(f"{proposition.proposition_id} belongs to no published model")
        statements[proposition.contract.id].append(proposition)
    known = {row.claim_id: row for row in claims.claims}
    files = {ref: SourceFiles(job.target_root, generated_sources(job, inventory))
             for ref, inventory in {row.graph.inventory.ref: row.graph.inventory for row in components}.items()}
    # Without a record for an inventory nobody looked, and the source decides what a question shows.
    access = {row.inventory: row for row in (
        ObjectAccess.from_mapping(item.read_json()) for item in job.inputs(LEAN_OBJECT_ACCESS))}
    threads = {row.inventory: row for row in (
        ThreadAccess.from_mapping(item.read_json()) for item in job.inputs(LEAN_THREAD_ACCESS))}
    questions = questions_for([Asked(
        Code(row.contract, row.manifest, row.graph, files[row.graph.inventory.ref], settings.max_source_characters,
             access.get(row.graph.inventory.ref), threads.get(row.graph.inventory.ref)),
        tuple(sorted(statements[row.contract.contract_id], key=lambda item: item.proposition_id)))
        for row in components], known)
    return tuple(_Checked(row, questions[row.contract.contract_id]) for row in components)


class _SameFinding:
    """Whether an earlier statement was about the same finding in code that has not changed since.

    Only then is another statement a further try at it.
    """

    def __init__(self, rounds: Iterable[EarlierRound], claims: ClaimSet) -> None:
        self._earlier: dict[str, set[str]] = {}
        for row in rounds:
            for claim in claims.claims:
                if self._unchanged(row, claim):
                    self._earlier.setdefault(claim.claim_id, set()).add(row.claims[claim.claim_id])

    @staticmethod
    def _unchanged(row: EarlierRound, claim: Claim) -> bool:
        upkeep = row.upkeep(claim)
        return (upkeep is not None and upkeep.statement is not None
                and upkeep.followed.status is TraceStatus.PRESENT
                and not any(change.kind in CODE_DEPENDENCIES or change.kind is DependencyKind.CLAIM
                            for change in upkeep.statement.changes))

    def __call__(self, earlier: DocumentRef, now: DocumentRef) -> bool:
        return earlier.id in self._earlier.get(now.id, ())


def _last_answer(task: Task, rounds: Iterable[EarlierRound]) -> StatementCheck | None:
    """The newest earlier answer about the same assumption, or about a statement for the same finding.

    One about a reported input has to match in both, and one about the words of a finding in the words.
    """
    found = None
    for row in rounds:
        for check in row.bundle.statement_checks:
            if check.subject is not task.subject or (
                    task.subject is CheckSubject.FAILURE_CLASS and check.subject_sha256 != task.subject_sha256):
                continue
            same_finding = (task.claim is None or check.claim is None
                            or row.claims.get(task.claim.id) == check.claim.id)
            by_name = task.claim is None or check.claim is None or task.subject is CheckSubject.REPORTED_INPUT
            if same_finding and (check.subject_id == task.subject_id or not by_name):
                found = check
    return found


def _why_asked(task: Task, last: StatementCheck | None, agent: Agent | None) -> str:
    if last is None:
        return "nothing was asked about this before"
    if last.subject_sha256 != task.subject_sha256:
        return "what the earlier answer was about has changed"
    if last.checker != agent:
        return "the earlier answer came from another agent, model or prompt"
    if last.lists is None:
        return "the earlier answer does not say which source was missing"
    return "source was missing when the earlier answer was given"


def _entry(task: Task, found: Kept | Reply, last: StatementCheck | None, counted_under: str | None,
           agent: Agent | None) -> tuple[RoundItem | None, QuestionRow]:
    def item(disposition: Disposition, reason: str, previous: DocumentRef | None, current: DocumentRef | None,
             cost: Cost) -> RoundItem:
        return RoundItem(ItemKind.STATEMENT_CHECK, item_name(task.subject, task.subject_id, task.subject_sha256),
                         disposition, reason, (), None, None, previous, current, cost)

    if isinstance(found, Kept):
        ref = found.check.ref
        return (item(Disposition.REUSED, "the same agent already answered this about the same content", ref, ref,
                     _NOTHING),
                QuestionRow(task.subject, task.subject_id, task.subject_sha256, QuestionResult.KEPT, None, ref, None,
                            None, counted_under, _NOTHING))
    cost, reason = found.cost, _why_asked(task, last, agent)
    if counted_under is not None:
        cost, reason = _NOTHING, f"{reason}; asked once in this run and counted under {counted_under}"
    previous, current = last and last.ref, found.check and found.check.ref
    row = QuestionRow(
        task.subject, task.subject_id, task.subject_sha256,
        QuestionResult.FAILED if current is None else QuestionResult.ANSWERED, found.task.request.identity_sha256,
        current, found.category, found.problem, counted_under, cost)
    if current is not None:
        return item(Disposition.REGENERATED if previous else Disposition.GENERATED, reason, previous, current,
                    cost), row
    if previous is not None:
        return item(Disposition.INVALIDATED, f"{reason}, and there is no new answer", previous, None, cost), row
    return None, row


def _round_items(job: JobContext, claims: ClaimSet, checker: Checker, reader: Checker,
                 checked: tuple[_Checked, ...], answers: Answers,
                 rounds: tuple[EarlierRound, ...]) -> dict[str, StatementCheckRoundItems]:
    """One document for each component, by contract ID. A question that several need is counted once."""
    found: dict[str, list[Kept | Reply]] = {}
    for given in (*answers.kept, *answers.replies):
        found.setdefault(given.task.subject_sha256, []).append(given)
    counted: dict[str, str] = {}
    agents = checking_agents(checker.agent, reader.agent)
    result = {}
    for row in checked:
        contract = row.component.contract
        earlier = tuple(item for item in rounds if item.contract_id == contract.contract_id)
        items: list[RoundItem | None] = []
        questions: list[QuestionRow] = []
        for task in row.questions.tasks:
            digest = task.subject_sha256
            entries = [_entry(task, given, _last_answer(task, earlier), counted.get(digest), agents.get(task.subject))
                       for given in found[digest]]
            items.append(entries[0][0])
            questions += [question for _, question in entries]
            counted.setdefault(digest, contract.contract_id)
        result[contract.contract_id] = StatementCheckRoundItems(
            job.run_id, claims.ref, contract.ref, row.component.manifest.ref, checker.agent,
            tuple(item.round_id for item in earlier),
            tuple(item for item in items if item is not None),
            (*questions, *(
                QuestionRow(item.kind, item.subject, None, QuestionResult.NOT_ASKED, None, None, "not_asked",
                            item.reason, None, _NOTHING) for item in row.questions.unasked)), reader.agent)
    return result


def _items_digest(documents: Iterable[Mapping[str, Any]]) -> str:
    return canonical_json_sha256(sorted(canonical_json_sha256(row) for row in documents))


def _unit(repository_root: Path, infer: Infer) -> Callable[[UnitContext], Mapping[str, Any]]:
    def check(unit: UnitContext) -> Mapping[str, Any]:
        job = unit.job
        if not load_contracts(job):
            return {"terminal_status": ProducerStatus.NOT_APPLICABLE.value, "sha256": None, "gaps": []}
        claims = load_claims(job)
        if claims is None:
            return {"terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value, "sha256": None, "gaps": [
                producer_gap(GapCode.INPUT_UNAVAILABLE, "no claim set was published, so there is nothing to check",
                             unit_id=unit.unit_id)]}
        settings = StatementCheckSettings.from_mapping(job.config.settings)
        components = _components(job)
        rounds = load_rounds(job, repository_root, claims, components)
        checked = _questions(job, settings, components, claims)
        checker = Checker.configured(settings, repository_root)
        reader = failure_reader(settings, repository_root)
        for agent in (checker, reader):
            pin_bundle(job.run_root, agent.bundle)

        def write(files: Iterable[Written]) -> None:
            for name, file, document in files:
                job.write_json(_BY_NAME[name], file, document)

        answers = answer_all(
            checker, reader, [task for row in checked for task in row.questions.tasks],
            [check for row in rounds for check in row.bundle.statement_checks], nonce=job.run_id,
            parallel=settings.parallel_questions, same_claim=_SameFinding(rounds, claims),
            on_reply=lambda reply: write(reply_files(reply)), infer=recorded(infer, unit), run_root=job.run_root)
        write(check_file(row.check) for row in answers.kept)
        documents = [row.to_dict() for row in _round_items(
            job, claims, checker, reader, checked, answers, rounds).values()]
        for document in documents:
            job.write_json(LEAN_STATEMENT_CHECK_ROUND_ITEMS, f"{document['contract']['sha256']}.json", document)

        given = [row.check for row in (*answers.kept, *answers.replies) if row.check is not None]
        judged = [row for row in given if row.subject is not CheckSubject.FAILURE_CLASS]
        # A retryable gap makes every resume of the run ask all questions again. So only a job that got no
        # answer at all, because it could not reach the model, reports one.
        no_access = not given and all(row.category in _NO_ACCESS for row in answers.replies)
        gaps = [producer_gap(
            GapCode.PRODUCER_REPORTED_GAP, f"no answer about {name}: {row.problem}"[:480],
            unit_id=unit.unit_id, scope_id=name, retryable=no_access)
            for row in answers.replies if row.check is None
            for name in (item_name(row.task.subject, row.task.subject_id, row.task.subject_sha256),)]
        gaps += [producer_gap(
            GapCode.PRODUCER_REPORTED_GAP, f"could not ask about {name}: {row.reason}"[:480],
            unit_id=unit.unit_id, scope_id=name) for part in checked for row in part.questions.unasked
            for name in (item_name(row.kind, row.subject, None),)]
        return {
            "terminal_status": (ProducerStatus.COMPLETED_WITH_GAPS if gaps else ProducerStatus.SUCCEEDED).value,
            "sha256": _items_digest(documents), "asked": len(answers.replies), "kept": len(answers.kept),
            **{answer.value: sum(row.answer is answer for row in judged) for answer in CheckAnswer},
            "failures_named": len(given) - len(judged),
            "unanswered": len(gaps), "gaps": gaps}
    return check


def _request_sha256(document: Mapping[str, Any]) -> str:
    """The words of a finding are saved as they were shown, without the form of the other questions."""
    return (StatementCheckRequest.from_mapping(document).identity_sha256 if "schema" in document
            else canonical_json_sha256(document))


def _says(answer: Mapping[str, Any], check: StatementCheck) -> bool:
    if check.subject is CheckSubject.FAILURE_CLASS:
        return set(answer["failure_classes"]) == set(check.failure_classes)
    return (answer["answer"] == (check.said or check.answer)
            and (check.passes_on is None or answer.get("passes_on") == check.passes_on))


def _validate_output(context: JobContext, result: Mapping[str, Any] | None) -> None:
    """Every question of the round items has its answer, and every new answer its request and response."""
    if result is None:
        raise ValueError("the job reported no result")

    def documents(name: str) -> dict[str, dict[str, Any]]:
        return {row.name: json.loads(row.read_bytes())
                for row in sorted(context.output_dir(_BY_NAME[name]).glob("*.json"))}

    checks_by_file, requests, responses, items = (documents(row.name) for row in PRODUCES)
    expected = result["outputs"][UNIT_ID]["sha256"]
    if expected is None:
        if checks_by_file or requests or responses or items:
            raise ValueError("records were published without round items")
        return
    if _items_digest(items.values()) != expected:
        raise ValueError("the round items changed after they were written")
    checks = {}
    for name, document in checks_by_file.items():
        check = StatementCheck.from_mapping(document)
        if check_file(check)[1] != name:
            raise ValueError(f"{name} is not named after its record")
        checks[check.ref] = check
    for name, document in requests.items():
        if f"{_request_sha256(document)}.json" != name:
            raise ValueError(f"request {name} is not named after its content")
    for name, document in responses.items():
        if f"{canonical_json_sha256(document)}.json" != name or document["schema"] != RESPONSE_SCHEMA:
            raise ValueError(f"response {name} is not named after its content")
    used, asked = set(), set()
    for name, document in items.items():
        read = StatementCheckRoundItems.from_mapping(document)
        if read.run_id != context.run_id or name != f"{read.contract.sha256}.json":
            raise ValueError(f"round items {name} belong to another run or contract")
        agents = checking_agents(read.checker, read.reader)
        for row in read.questions:
            if row.request_sha256 is not None:
                asked.add(f"{row.request_sha256}.json")
            if row.check is None:
                continue
            check = checks.get(row.check)
            if check is None or (check.subject, check.subject_sha256) != (row.subject, row.subject_sha256):
                raise ValueError(f"the answer about {row.subject_id} was not published")
            if check.checker != agents.get(row.subject):
                raise ValueError(f"the answer about {row.subject_id} is not from the agent that is configured for it")
            used.add(row.check)
            response = responses.get(f"{check.response_sha256}.json")
            if row.request_sha256 is not None and (
                    response is None or not _says(response["answer"], check)
                    or {row.request_sha256, response["request_sha256"]} != {check.request_sha256}):
                raise ValueError(f"the answer about {row.subject_id} does not match its request and response")
    if used != set(checks) or asked != set(requests):
        raise ValueError("the round items do not list every question that was published")


def build_job(*, infer: Infer = default_infer, repository_root: Path = ROOT) -> Job:
    units = (Unit(UNIT_ID, _unit(repository_root, infer)),)
    return Job(
        JOB_ID, "lean_statement_check", UnitExecutor(units).execute, units=units,
        produces=PRODUCES, consumes=CONSUMES, target_access=TargetAccess.CHECKOUT,
        dispatch=DispatchClass.REVIEW_GRAPH, input_validators=(_validate_input,),
        output_validators=(_validate_output,), schema_identity=LEAN_STATEMENT_CHECK_ROUND_ITEMS.schema,
        external_input_identity=lean_code_identity(JOB_ID),
    )
