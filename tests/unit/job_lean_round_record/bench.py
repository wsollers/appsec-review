"""Runs of the job after made-up upstream jobs. A later run is configured with the written ``next-run.toml``."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
import json
from pathlib import Path
import tomllib
from typing import Any

from appsec_review.config import load_config
from appsec_review.interchange import producer_gap
from appsec_review.jobs import artifacts as A
from appsec_review.jobs.job_lean_determination import records as D
from appsec_review.jobs.job_lean_proposition_freeze import records as F
from appsec_review.jobs.job_lean_round_record import JOB_ID, build_job
from appsec_review.jobs.job_lean_round_record.records import SETTINGS_NAME, published_run, read_saved, round_folder
from appsec_review.jobs.job_lean_statement_check import records as S
from appsec_review.lean.determination._fields import Document, plain
from appsec_review.lean.determination.bundle import RoundBundle, SavedPart
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.dependencies import Grounds
from appsec_review.lean.determination.facts import FactProof
from appsec_review.lean.determination.identity import Agent, Cost
from appsec_review.lean.determination.model import ModelDisagreement
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.result import DeterminationResult, EarlierDecision
from appsec_review.lean.determination.reuse import follow_on
from appsec_review.lean.determination.rounds import RoundItem
from appsec_review.lean.determination.run_record import RUN_NAME, SavedRun
from appsec_review.lean.determination.statement_check import StatementCheck
from appsec_review.lean.determination.vocabulary import Disposition, ItemKind
from appsec_review.runtime import Artifact, Job, JobContext, JobRunner, TargetAccess
from appsec_review.runtime.artifacts import current_link_path, iter_instance_gaps
from tests.capture_fakes import build_capture_toml
from tests.unit.job_lean_claim_intake.review import toml
from tests.unit.lean_determination.examples import CHECKER, Target, claim_set, closed, part_checks, sha

INTAKE, MODEL, COMPARE, FREEZE, CHECK, FACTS, DECIDE = JOBS = (
    A.LEAN_CLAIM_SET.job, A.LEAN_MODEL_MANIFEST.job, A.LEAN_FUNCTION_CORRESPONDENCE.job, A.LEAN_FROZEN_PROPOSITION.job,
    A.LEAN_STATEMENT_CHECK.job, A.LEAN_FACT_PROOF.job, A.LEAN_DETERMINATION_RESULT.job)
FREE = Cost(cost_microusd=0)
PREPARED = Cost(wall_ms=1000, cost_microusd=0)
WRITING = Cost(wall_ms=40, model_calls=1, cost_microusd=0)
SECRET = "The search gave up after twelve tries."
READER = "job_reader"


@dataclass(frozen=True)
class Upstream:
    """What the other jobs of one run published. ``unfinished`` ones left nothing behind, and ``crashed`` ones
    failed twice under the runtime's guard, which then publishes placeholders for them.

    ``unreadable`` are the reasons why contract files could not be used.
    ``differing`` are the inputs on which the comparison found a wrong model.
    ``real`` gets the run's ID and returns files that replace every made-up file of the same artifacts.
    """

    target: Target
    claims: tuple[Claim, ...]
    contracts: tuple[Target, ...] = ()
    failed: tuple[Target, ...] = ()
    unreadable: tuple[str, ...] = ()
    propositions: tuple[FrozenProposition, ...] = ()
    unfrozen: tuple[DeterminationResult, ...] = ()
    results: tuple[DeterminationResult, ...] = ()
    homes: Mapping[str, str | None] = field(default_factory=dict)
    builds: tuple[Target, ...] = ()
    unfinished: frozenset[str] = frozenset()
    crashed: frozenset[str] = frozenset()
    gaps: frozenset[str] = frozenset()
    summary: bool = True
    freeze_items: tuple[RoundItem, ...] = ()
    failed_questions: tuple[S.QuestionRow, ...] = ()
    facts_of: tuple[Target, ...] = ()
    extra: tuple[tuple[Artifact, str, bytes], ...] = ()
    differing: tuple[ModelDisagreement, ...] = ()
    checker: Agent = CHECKER
    real: Callable[[str], Mapping[Artifact, Mapping[str, bytes]]] = lambda _: {}


@dataclass(frozen=True)
class Outcome:
    status: Mapping[str, Any]
    gaps: dict[str | None, str]
    run: SavedRun
    rounds: tuple[RoundBundle, ...]
    folder: Path

    @property
    def parts(self) -> dict[str | None, SavedPart]:
        return {row.contract_id: row for row in (*self.rounds, self.run.uncovered)}

    @property
    def where(self) -> dict[str, str | None]:
        """The part that has each claim."""
        return {row.claim_id: name for name, part in self.parts.items() for row in part.claims.claims}

    @property
    def settings(self) -> dict[str, Any]:
        return tomllib.loads((self.folder / A.LEAN_NEXT_RUN_SETTINGS.name / SETTINGS_NAME).read_text("utf-8"))

    def result(self, claim_id: str) -> DeterminationResult:
        return next(row for part in self.parts.values() for row in part.results if row.claim.id == claim_id)

    def after(self, result: DeterminationResult, claim_id: str | None = None) -> DeterminationResult:
        """The result as the successor of what this run decided about the claim."""
        name = claim_id or result.claim.id
        earlier = EarlierDecision.of(self.result(name), self.parts[self.where[name]].round_id)
        return follow_on(result, earlier, "See the plan.")


def _raw(document: Document | Mapping[str, Any]) -> bytes:
    return json.dumps(document.to_dict() if isinstance(document, Document) else document).encode()


def _summary(up: Upstream) -> dict[str, Any]:
    def row(target: Target, **more: Any) -> dict[str, Any]:
        return {"contract_id": target.component, "configured_contract": plain(target.contract.ref),
                "build_profile": target.contract.build_profile, **more}

    return {"components": [*(row(item, status="generated", contract=plain(item.contract.ref),
                                 manifest=plain(item.manifest.ref)) for item in up.contracts),
                           *(row(item, status="failed", reason="Clang ran out of memory.") for item in up.failed)],
            "gaps": [producer_gap("input_unavailable", reason, unit_id="made.up") for reason in up.unreadable]}


def _determination(up: Upstream, run_id: str) -> D.DeterminationRoundItems:
    settled, claims = {row.ref for row in up.unfrozen}, []
    for row in up.results:
        copied = row.ref in settled
        claims.append(D.ClaimRow(
            up.homes.get(row.claim.id, row.contract.id if row.contract else None), row.claim,
            D.Route.SETTLED if copied else D.Route.SEARCHED, row.outcome, row.undecided_reason,
            RoundItem.for_decision(row), FREE if copied else row.cost, D.LeanUse(), (), ()))
    return D.DeterminationRoundItems(*_round(up, run_id), PREPARED, D.LeanUse(), tuple(claims))


def _facts(up: Upstream, run_id: str) -> D.FactRoundItems:
    return D.FactRoundItems(*_round(up, run_id), FREE, D.LeanUse(), tuple(
        D.FactRow(target.component, proof.statement, proof.ref, None, _fact_item(proof), D.LeanUse(), ())
        for target in up.facts_of for proof in target.fact_proofs))


def _round(up: Upstream, run_id: str) -> tuple[Any, ...]:
    return (run_id, claim_set(up.target, *up.claims).ref, tuple(row.contract.ref for row in up.contracts),
            tuple(row.manifest.ref for row in up.contracts), (), sha("settings"))


def _fact_item(proof: FactProof) -> RoundItem:
    return RoundItem(ItemKind.FACT, proof.statement.id, Disposition.GENERATED, SECRET, (), None, None, None, proof.ref,
                     proof.cost)


def _frozen(up: Upstream, run_id: str) -> F.FreezeRoundItems:
    current = {row.contract.ref for row in up.contracts}
    kept = {row.ref for row in up.propositions if row.contract not in current}
    asked = F.StatementTry(1, F.TryResult.FROZEN, None, "It compiled.", WRITING, False, "made-up", "model", None, None,
                           None, None, None, "V-1/1")
    rows = [F.ClaimRow(row.claim, row.contract.id, F.Route.KEPT, row.ref, None, "It still holds.", FREE, ())
            if row.ref in kept else
            F.ClaimRow(row.claim, row.contract.id, F.Route.WRITTEN, row.ref, None, "It is stated.", WRITING, (asked,))
            for row in up.propositions]
    rows += [F.ClaimRow(row.claim, up.homes.get(row.claim.id), F.Route.SETTLED, row.ref, row.undecided_reason,
                        row.explanation, row.cost, ()) for row in up.unfrozen]
    items = (*(RoundItem(ItemKind.PROPOSITION, row.proposition_id, Disposition.REUSED, "It still holds.", (), None, None,
                         row.ref, row.ref, FREE) if row.ref in kept else
               RoundItem(ItemKind.PROPOSITION, row.proposition_id, Disposition.GENERATED, "It is new.", (), None, None,
                         None, row.ref, WRITING) for row in up.propositions), *up.freeze_items)
    return F.FreezeRoundItems(run_id, claim_set(up.target, *up.claims).ref, tuple(row.contract.ref for row in up.contracts),
                              tuple(row.manifest.ref for row in up.contracts), (), PREPARED, items, tuple(rows))


def _checked(up: Upstream, target: Target) -> tuple[StatementCheck, ...]:
    claims = {row.claim_id: row for row in up.claims}
    rows = {}
    for row in up.propositions:
        if row.contract.id == target.contract.ref.id:
            rows |= {item.check_id: item for item in target.checks(claims[row.claim.id], row, checker=up.checker)}
        for owner in up.contracts:
            if owner.contract.ref.id == row.contract.id:
                rows |= {item.check_id: closed(replace(item, checker=up.checker))
                         for part in Grounds.of(row, owner.state).parts
                         if part.state.contract.ref == target.contract.ref for item in part_checks(part)}
    return tuple(rows.values())


def _questions(up: Upstream, target: Target, run_id: str) -> S.StatementCheckRoundItems:
    rows = tuple(S.QuestionRow(row.subject, row.subject_id, sha("subject"), S.QuestionResult.KEPT, None, row.ref, None,
                               None, None, FREE) for row in _checked(up, target))
    return S.StatementCheckRoundItems(run_id, claim_set(up.target, *up.claims).ref, target.contract.ref,
                                      target.manifest.ref, up.checker, (), (), (*rows, *up.failed_questions))


def _documents(up: Upstream, run_id: str) -> dict[str, list[tuple[Artifact, str, bytes]]]:
    found: list[tuple[Artifact, str, bytes]] = [
        (A.LEAN_CLAIM_SET, "lean-claim-set.json", _raw(claim_set(up.target, *up.claims))),
        (A.LEAN_CLAIM_INTAKE, "lean-claim-intake.json", b"{}")]
    if up.summary:
        found.append((A.LEAN_MODEL_GENERATION_TOOL_IO, "summary.json", _raw(_summary(up))))
    for inventory in {row.graph.inventory.build_profile: row.graph.inventory for row in up.builds or (up.target,)}.values():
        found.append((A.LEAN_SNAPSHOT_INVENTORY, f"{inventory.build_profile}/snapshot-inventory.json", _raw(inventory)))
    for row in up.contracts:
        of = {"contract": plain(row.contract.ref), "manifest": plain(row.manifest.ref)}
        folder = round_folder(row.component)
        wrong = [item for item in up.differing if item.contract_id == row.contract.contract_id]
        found += [(A.LEAN_COMPARISON_DISAGREEMENT, f"{folder}/{item.ref.sha256[:20]}.json", _raw(item)) for item in wrong]
        found += [(A.LEAN_COMPONENT_CONTRACT, f"{folder}/component-contract.json", _raw(row.contract)),
                  (A.LEAN_MODEL_MANIFEST, f"{folder}/model-manifest.json", _raw(row.manifest)),
                  (A.LEAN_MODEL_ROUND_ITEMS, f"{folder}/model-round-items.json", _raw({**of, "items": [
                      plain(RoundItem(ItemKind.MODEL, "parse", Disposition.GENERATED, "It is new.", (), None, None, None,
                                      row.manifest.ref, Cost(wall_ms=5, cost_microusd=0)))]})),
                  (A.LEAN_CORRESPONDENCE_ROUND_ITEMS, f"{folder}/correspondence-round-items.json", _raw({
                      **of, "items": [], "disagreements": [plain(item.ref) for item in wrong]})),
                  (A.LEAN_STATEMENT_CHECK_ROUND_ITEMS, f"{row.contract.ref.sha256}.json", _raw(_questions(up, row, run_id)))]
        found += [(A.LEAN_FUNCTION_CORRESPONDENCE, f"{folder}/{sha(name)[:20]}.json", _raw(item))
                  for name, item in row.state.correspondences.items()]
        found += [(A.LEAN_STATEMENT_CHECK, f"{item.ref.sha256}.json", _raw(item)) for item in _checked(up, row)]
    if up.contracts:
        found += [(A.LEAN_FREEZE_ROUND_ITEMS, "lean-freeze-round-items.json", _raw(_frozen(up, run_id))),
                  (A.LEAN_FACT_ROUND_ITEMS, "lean-fact-round-items.json", _raw(_facts(up, run_id))),
                  (A.LEAN_DETERMINATION_ROUND_ITEMS, "lean-determination-round-items.json", _raw(_determination(up, run_id)))]
    for artifact, rows in ((A.LEAN_FROZEN_PROPOSITION, up.propositions), (A.LEAN_UNFROZEN_RESULT, up.unfrozen),
                           (A.LEAN_DETERMINATION_RESULT, up.results)):
        found += [(artifact, f"{item.ref.sha256}.json", _raw(item)) for item in rows]
    for row in up.facts_of:
        found += [(A.LEAN_FACT_STATEMENT, f"{item.ref.sha256}.json", _raw(item)) for item in row.fact_statements]
        found += [(A.LEAN_FACT_PROOF, f"{item.ref.sha256}.json", _raw(item)) for item in row.fact_proofs]
        found.append((A.LEAN_FACT_PROOF_SOURCE, f"{sha('fact source')}.lean", b"fact source"))
    if any(row.proof for row in up.results):
        found.append((A.LEAN_PROOF_SOURCE, f"{sha('proof source')}.lean", b"proof source"))
    by_job: dict[str, list[tuple[Artifact, str, bytes]]] = {name: [] for name in JOBS}
    real = up.real(run_id)
    for item in (*(row for row in found if row[0] not in real), *up.extra,
                 *((artifact, name, content) for artifact, files in real.items() for name, content in files.items())):
        by_job[item[0].job].append(item)
    return by_job


def record(root: Path, up: Upstream, previous: Outcome | None = None, *, enabled: bool = True,
           continues: Mapping[str, Any] | None = None, guarded: bool = False) -> Outcome | Mapping[str, Any]:
    """The outcome, or only the job's status when it saved nothing.

    ``guarded`` runs the job as Dagster does: if it fails twice, it ends with gaps and placeholders.
    """
    settings = {INTAKE: {"enabled": True, "run_findings": True, "run_states": [], "lists": [], "sarif": []},
                MODEL: {"enabled": True, "target": "demo", **(previous.settings if previous else {}), **(continues or {})},
                COMPARE: {"enabled": False}, JOB_ID: {"enabled": enabled}}
    lines = ["[runtime]", 'runs_dir = "runs"', 'data_dir = "data"']
    for job_id in (*JOBS, JOB_ID, READER):
        lines += [f"[jobs.{job_id}]", f'name = "{job_id.removeprefix("job_")}"']
        if values := settings.get(job_id):
            lines += [f"[jobs.{job_id}.settings]", *(f"{name} = {toml(value)}" for name, value in values.items())]
    lines += [f"[jobs.{JOB_ID}.steps.publish]", "workers = 1", f"[jobs.{JOB_ID}.steps.publish.tasks.round_record]", ""]
    config = root / "appsec-review.toml"
    config.write_text("\n".join(lines) + build_capture_toml(), encoding="utf-8")
    loaded = load_config(config)
    run_id = None
    documents: dict[str, list[tuple[Artifact, str, bytes]]] = {}
    for job_id in JOBS:
        def publish(context: JobContext, job_id: str = job_id) -> dict[str, Any]:
            if job_id in up.crashed:
                raise RuntimeError("made-up crash")
            if not documents:
                documents.update(_documents(up, context.run_id))
            rows = documents[job_id]
            for artifact, name, content in rows:
                context.write_bytes(artifact, name, content)
            if job_id in up.gaps:
                context.record_gap(producer_gap("producer_failed", SECRET, unit_id="made.up", scope_id=job_id))
                return {"terminal_status": "COMPLETED_WITH_GAPS"}
            return {"terminal_status": "SUCCEEDED" if rows else "NOT_APPLICABLE"}

        if job_id not in up.unfinished:
            produces = A.ARTIFACTS_BY_JOB[job_id]
            run_id = JobRunner(loaded, oom_guard=job_id in up.crashed).run(
                Job(job_id, job_id.removeprefix("job_"), publish, target_access=TargetAccess.NONE,
                    produces=produces), run_id=run_id)["run_id"]
    outcome = JobRunner(loaded, oom_guard=guarded).run(
        build_job(), run_id=run_id, target_root=root, source_fingerprint=up.target.snapshot.content_sha256 or "")
    folder = current_link_path(loaded.runtime.runs_dir / outcome["run_id"], JOB_ID) / "out"
    rounds, found = folder / A.LEAN_ROUND_BUNDLE.name, None
    if (folder / A.LEAN_RUN_RECORD.name / RUN_NAME).is_file():
        found = read_saved(folder / A.LEAN_RUN_RECORD.name, rounds if rounds.is_dir() else None)

    def report(context: JobContext) -> dict[str, Any]:
        assert published_run(context) == found
        return {"terminal_status": "SUCCEEDED"}

    JobRunner(loaded).run(Job(READER, "reader", report, target_access=TargetAccess.NONE,
                   consumes=(A.LEAN_RUN_RECORD, A.LEAN_ROUND_BUNDLE)), run_id=run_id)
    gaps = [(row.scope_id, row.reason) for row in iter_instance_gaps(folder.parent)]
    if found is None:
        assert guarded or not any(folder.glob("*/*"))
        return {**outcome["status"], "gaps": gaps}
    return Outcome(outcome["status"], dict(gaps), *found, folder)
