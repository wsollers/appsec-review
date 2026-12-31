"""Decide every claim: carry over what still holds, look for a failing input, and then for a proof."""
from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import replace
from typing import Any

from appsec_review.inference import Infer
from appsec_review.inference import infer as default_infer
from appsec_review.interchange import GapCode, producer_gap
from appsec_review.jobs.artifacts import (
    LEAN_BROKEN_DESCRIPTION,
    LEAN_DETERMINATION_RESULT,
    LEAN_DETERMINATION_ROUND_ITEMS,
    LEAN_DETERMINATION_TOOL_IO,
    LEAN_FACT_LEMMAS,
    LEAN_FACT_PROOF,
    LEAN_FACT_ROUND_ITEMS,
    LEAN_MODEL_DISAGREEMENT,
    LEAN_OUTSIDE_ANSWER_CHECK,
    LEAN_PROOF_SOURCE,
)
from appsec_review.jobs.lean_code import lean_code_identity
from appsec_review.lean.determination.acceptance import check_complete
from appsec_review.lean.determination.identity import Cost
from appsec_review.lean.determination.disagreements import Unfound
from appsec_review.lean.determination.model import DescriptionTests, ModelDisagreement
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.determination.reuse import count_undecided
from appsec_review.lean.determination.rounds import RoundItem
from appsec_review.lean.determination.statement_check import StatementCheck
from appsec_review.lean.determination.vocabulary import CheckSubject, UndecidedReason
from appsec_review.runtime import DispatchClass, Job, JobContext, TargetAccess, Unit, UnitExecutor

from . import inputs as shared
from .decide import Decider
from .inputs import Inputs, modeled_parts, with_facts
from .lemmas import FactLemmas
from .outcome import Case
from .reading import Lost, Reader
from .records import ClaimRow, DeterminationRoundItems, FactRoundItems, LeanUse, ObstacleRow, Route
from .settings import JOB_ID, DeterminationSettings
from .stage import (
    OpenToolbox,
    Stage,
    configured,
    job_status,
    published,
    published_items,
    require_sources,
    unit_work,
)
from .tools import Workshop

CONSUMES = (*shared.CONSUMES, LEAN_FACT_ROUND_ITEMS, LEAN_FACT_PROOF, LEAN_FACT_LEMMAS)
PRODUCES = (LEAN_DETERMINATION_RESULT, LEAN_MODEL_DISAGREEMENT, LEAN_BROKEN_DESCRIPTION, LEAN_OUTSIDE_ANSWER_CHECK,
            LEAN_PROOF_SOURCE, LEAN_DETERMINATION_ROUND_ITEMS, LEAN_DETERMINATION_TOOL_IO)
TOPOLOGY = {"publish": ("decisions",)}
UNIT_ID = "publish.decisions"
_FAILED = (UndecidedReason.TOOL_FAILURE, UndecidedReason.RESOURCE_LIMIT, UndecidedReason.NOT_REACHED)


def _claim_row(case: Case) -> ClaimRow:
    result, settled = case.result, case.route is Route.SETTLED
    changes = case.upkeep.decision.changes if case.upkeep is not None else ()
    item = RoundItem.for_decision(result, () if settled or case.route is Route.KEPT else changes)
    return ClaimRow(
        case.contract_id, case.claim.ref, case.route, result.outcome, result.undecided_reason, item,
        Cost(cost_microusd=0) if settled else result.cost, sum((row.lean for row in case.steps), LeanUse()),
        tuple(ObstacleRow(row.reason, row.subject, row.text) for row in case.obstacles), tuple(case.steps))


def _publish(stage: Stage, cases: Sequence[Case], disagreements: Sequence[ModelDisagreement],
             contradictions: Sequence[DescriptionTests], answers: Sequence[StatementCheck]) -> dict[str, Any]:
    job, results = stage.job, [row.result for row in cases]
    problems = check_complete(stage.inputs.claims, results)
    if problems:
        raise ValueError("; ".join(problems[:20]))
    for row in results:
        job.write_json(LEAN_DETERMINATION_RESULT, f"{row.ref.sha256}.json", row.to_dict())
    for row in disagreements:
        job.write_json(LEAN_MODEL_DISAGREEMENT, f"{row.ref.sha256}.json", row.to_dict())
    for tests in contradictions:
        job.write_json(LEAN_BROKEN_DESCRIPTION, f"{tests.ref.sha256}.json", tests.to_dict())
    for answer in answers:
        job.write_json(LEAN_OUTSIDE_ANSWER_CHECK, f"{answer.ref.sha256}.json", answer.to_dict())
    for name, source in stage.sources(results).items():
        job.write_bytes(LEAN_PROOF_SOURCE, f"{name}.lean", source)
    document = DeterminationRoundItems(
        *stage.head(), tuple(_claim_row(row) for row in cases), tuple(row.ref for row in disagreements),
        tuple(row.ref for row in contradictions), tuple(row.ref for row in answers)).to_dict()
    job.write_json(LEAN_DETERMINATION_ROUND_ITEMS, LEAN_DETERMINATION_ROUND_ITEMS.pattern, document)
    return document


def _needs_facts(inputs: Inputs) -> bool:
    return any(part.needs for row in inputs.statements.values()
               for part in inputs.grounds[row.contract.id].state.facts_needed(row.assumption_ids).values())


def _few(names: Sequence[str]) -> str:
    more = f" and {len(names) - 2} more" if len(names) > 2 else ""
    return ", ".join(name if len(name) <= 80 else f"{name[:77]}..." for name in names[:2]) + more


def _unfound(row: Unfound) -> str:
    held = (f"{_few(row.instead)} has the same name or code and counts as the same" if row.instead else
            "Nothing modeled has the same name or code, so a changed copy under a new name is not held back")
    return (f"an earlier round saw a wrong model where {_few([gone.key for gone in row.gone])} "
            f"{'ran' if row.item.traced else 'can have run'}, and no build has it any more. {held}")


def _gaps(stage: Stage, cases: Sequence[Case], facts: FactRoundItems | None) -> list[Any]:
    """What this run could not examine because something was missing or broke."""
    inputs = stage.inputs
    rows = stage.lost()
    rows += [(GapCode.INPUT_UNAVAILABLE, row.round_id,
              f"this run has no model of {row.contract_id}, so its earlier decisions were not reused")
             for row in inputs.rounds if row.plan is None and row.contract_id is not None]
    recorded = next((row.state.description_tests or {} for row in inputs.grounds.values()), {})
    lost = Counter(contract_id for row in recorded.values() for contract_id, _ in row.missing)
    rows += [(GapCode.INPUT_UNAVAILABLE, contract_id,
              f"{contract_id}: {count} record(s) of whether real calls fit the description of an outside function are "
              "missing or can't be read, so no claim that rests on one of these descriptions can be refuted")
             for contract_id, count in sorted(lost.items())]
    known = next((row.state.disagreements for row in inputs.grounds.values()), None)
    if known is not None:
        rows += [(GapCode.INPUT_UNAVAILABLE, row.item.disagreement_id, _unfound(row))
                 for row in known.unfound(inputs.builds.values(), modeled_parts(inputs.grounds))]
    if (facts is not None and facts.settings_sha256 != stage.settings_sha256
            and any(row.problem is not None for row in facts.facts)):
        rows.append((GapCode.INPUT_UNAVAILABLE, inputs.claims.ref.sha256,
                     "some facts about objects have no proof, and were searched for with other settings than those of "
                     "this job. Only running job_lean_fact_proof again tries them with the current settings"))
    rows += [(GapCode.PRODUCER_REPORTED_GAP, row.claim.ref.sha256, row.result.explanation[:480])
             for row in cases if row.result.undecided_reason in _FAILED]
    return [producer_gap(code, text, unit_id=stage.unit.unit_id, scope_id=scope) for code, scope, text in rows]


def _decide(stage: Stage) -> tuple[Mapping[str, Any], Sequence[Any], Mapping[str, Any]]:
    reader, helpful = Reader(stage.job), Reader(stage.job)
    inputs, facts = with_facts(reader, stage.inputs)
    known = helpful.records(LEAN_FACT_LEMMAS, FactLemmas.from_mapping,
                            "The proof search starts without them.")[0] if facts else ()
    if facts is None and not reader.lost:
        reader.lost.append(Lost(LEAN_FACT_ROUND_ITEMS.name, "no facts about objects were published, so no claim that rests "
                                "on one can be refuted"))
    needed = reader.lost if _needs_facts(inputs) else ()
    inputs = replace(inputs, lost=(*inputs.lost, *needed, *helpful.lost))
    stage = replace(stage, inputs=inputs)
    for _, lemmas in known:
        if lemmas.contract_id in inputs.grounds:
            lemmas.put_on(stage.search.shelf(lemmas.contract_id), inputs.grounds[lemmas.contract_id])
    decider = Decider(inputs, stage.tools, stage.search, stage.store, stage.meter, stage.preparation,
                      stage.job.target_root, stage.workers, stage.deadline, stage.ask_about)
    cases = decider.decide()
    document = _publish(stage, cases, decider.disagreements, decider.contradictions, decider.answers)
    counts = Counter(row.result.outcome.value for row in cases)
    return document, _gaps(stage, cases, facts), {
        "claims": len(cases), "outcomes": dict(sorted(counts.items())),
        "undecided": count_undecided(row.result for row in cases), "disagreements": len(decider.disagreements),
        "contradictions": len(decider.contradictions), "outside_answers": len(decider.answers)}


def _validate_output(context: JobContext, result: Mapping[str, Any] | None) -> None:
    """Every claim has exactly one readable result, and everything that a result names was published."""
    results = published(context, LEAN_DETERMINATION_RESULT, DeterminationResult)
    disagreements = published(context, LEAN_MODEL_DISAGREEMENT, ModelDisagreement)
    contradictions = published(context, LEAN_BROKEN_DESCRIPTION, DescriptionTests)
    answers = published(context, LEAN_OUTSIDE_ANSWER_CHECK, StatementCheck)
    found = published_items(context, result, UNIT_ID, LEAN_DETERMINATION_ROUND_ITEMS, DeterminationRoundItems,
                            [results, disagreements, contradictions, answers])
    if found is None:
        return
    items, claims = found
    problems = check_complete(claims, results.values())
    if problems:
        raise ValueError("; ".join(problems[:20]))
    if {(row.claim, row.item.current) for row in items.claims} != {(row.claim, ref) for ref, row in results.items()}:
        raise ValueError("the round items and the results do not match")
    if set(items.disagreements) != set(disagreements):
        raise ValueError("the round items and the records of wrong models do not match")
    if set(items.contradictions) != set(contradictions):
        raise ValueError("the round items and the records of wrong descriptions do not match")
    if set(items.outside_answers) != set(answers) or any(
            row.subject is not CheckSubject.OUTSIDE_ANSWER for row in answers.values()):
        raise ValueError("the round items and the answers about outside functions do not match")
    require_sources(context, LEAN_PROOF_SOURCE, results.values())


def build_job(*, infer: Infer = default_infer, open_toolbox: OpenToolbox = Workshop) -> Job:
    units = (Unit(UNIT_ID, unit_work(DeterminationSettings.from_mapping, _decide, infer, open_toolbox)),)
    return Job(
        JOB_ID, "lean_determination", UnitExecutor(units).execute, units=units,
        produces=PRODUCES, consumes=CONSUMES, target_access=TargetAccess.CHECKOUT,
        dispatch=DispatchClass.REVIEW_GRAPH,
        input_validators=(configured(JOB_ID, TOPOLOGY, DeterminationSettings.from_mapping),),
        output_validators=(_validate_output,), result_transform=job_status,
        schema_identity=LEAN_DETERMINATION_ROUND_ITEMS.schema,
        external_input_identity=lean_code_identity(JOB_ID),
    )
