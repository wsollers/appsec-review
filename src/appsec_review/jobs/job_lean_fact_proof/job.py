"""Prove the facts about objects that claims of this run rest on, each of them once.

This is a job of its own because it can take many hours: when the decisions about claims fail or are
repeated, its proofs stay.
"""
from __future__ import annotations

import json
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from appsec_review.inference import Infer
from appsec_review.inference import infer as default_infer
from appsec_review.interchange import GapCode, producer_gap
from appsec_review.jobs.artifacts import (
    LEAN_FACT_LEMMAS,
    LEAN_FACT_PROOF,
    LEAN_FACT_PROOF_SOURCE,
    LEAN_FACT_ROUND_ITEMS,
    LEAN_FACT_STATEMENT,
    LEAN_FACT_TOOL_IO,
)
from appsec_review.jobs.job_lean_determination.inputs import CONSUMES
from appsec_review.jobs.job_lean_determination.lemmas import FactLemmas
from appsec_review.jobs.job_lean_determination.records import FactRoundItems
from appsec_review.jobs.job_lean_determination.stage import (
    OpenToolbox,
    Stage,
    configured,
    job_status,
    published,
    published_items,
    require_sources,
    unit_work,
)
from appsec_review.jobs.job_lean_determination.tools import Workshop
from appsec_review.jobs.lean_code import lean_code_identity
from appsec_review.lean.determination.facts import FactProof, FactStatement
from appsec_review.runtime import DispatchClass, Job, JobContext, TargetAccess, Unit, UnitExecutor

from .facts import Fact, FactProver
from .settings import JOB_ID, FactProofSettings

PRODUCES = (LEAN_FACT_STATEMENT, LEAN_FACT_PROOF, LEAN_FACT_PROOF_SOURCE, LEAN_FACT_LEMMAS, LEAN_FACT_ROUND_ITEMS,
            LEAN_FACT_TOOL_IO)
TOPOLOGY = {"publish": ("facts",)}
UNIT_ID = "publish.facts"


def _publish(stage: Stage, facts: Sequence[Fact]) -> dict[str, Any]:
    job = stage.job
    proofs = {row.record.ref.sha256: row.record for row in facts}
    for artifact, rows in ((LEAN_FACT_STATEMENT, {row.statement.ref.sha256: row.statement for row in facts}),
                           (LEAN_FACT_PROOF, proofs)):
        for name, row in rows.items():
            job.write_json(artifact, f"{name}.json", row.to_dict())
    for name, source in stage.sources(proofs.values()).items():
        job.write_bytes(LEAN_FACT_PROOF_SOURCE, f"{name}.lean", source)
    for name, ground in stage.inputs.grounds.items():
        lemmas = FactLemmas.of(ground, stage.search.shelf(name))
        if lemmas.pieces or lemmas.closed:
            job.write_json(LEAN_FACT_LEMMAS, f"{ground.folder}.json", lemmas.to_dict())
    document = FactRoundItems(*stage.head(), tuple(row.row for row in facts)).to_dict()
    job.write_json(LEAN_FACT_ROUND_ITEMS, LEAN_FACT_ROUND_ITEMS.pattern, document)
    return document


def _prove(stage: Stage) -> tuple[Mapping[str, Any], Sequence[Any], Mapping[str, Any]]:
    facts = FactProver(stage.inputs, stage.tools, stage.search, stage.store, stage.meter, stage.preparation,
                       stage.workers, stage.deadline).prove()
    document = _publish(stage, facts)
    rows = stage.lost()
    rows += [(GapCode.PRODUCER_REPORTED_GAP, row.statement.ref.sha256, row.record.detail[:480])
             for row in facts if row.record.unfinished and row.pointless is None and row.first is None]
    gaps = [producer_gap(code, text, unit_id=stage.unit.unit_id, scope_id=scope) for code, scope, text in rows]
    counts = Counter("proved" if row.record.proof is not None else "unproved" for row in facts)
    return document, gaps, {"facts": len(facts), "outcomes": dict(sorted(counts.items()))}


def _validate_output(context: JobContext, result: Mapping[str, Any] | None) -> None:
    """Every fact has a readable statement and record, and everything that a record names was published."""
    statements = published(context, LEAN_FACT_STATEMENT, FactStatement)
    proofs = published(context, LEAN_FACT_PROOF, FactProof)
    found = published_items(context, result, UNIT_ID, LEAN_FACT_ROUND_ITEMS, FactRoundItems, [statements, proofs])
    if found is None:
        return
    items, _claims = found
    if {row.proof for row in items.facts} != set(proofs) or {row.statement for row in items.facts} != set(statements):
        raise ValueError("the round items and the records about facts do not match")
    require_sources(context, LEAN_FACT_PROOF_SOURCE, proofs.values())
    for path in context.output_dir(LEAN_FACT_LEMMAS).glob(LEAN_FACT_LEMMAS.pattern):
        FactLemmas.from_mapping(json.loads(path.read_bytes()))


def build_job(*, infer: Infer = default_infer, open_toolbox: OpenToolbox = Workshop) -> Job:
    units = (Unit(UNIT_ID, unit_work(FactProofSettings.from_mapping, _prove, infer, open_toolbox)),)
    return Job(
        JOB_ID, "lean_fact_proof", UnitExecutor(units).execute, units=units,
        produces=PRODUCES, consumes=CONSUMES, target_access=TargetAccess.CHECKOUT,
        dispatch=DispatchClass.REVIEW_GRAPH,
        input_validators=(configured(JOB_ID, TOPOLOGY, FactProofSettings.from_mapping),),
        output_validators=(_validate_output,), result_transform=job_status,
        schema_identity=LEAN_FACT_ROUND_ITEMS.schema,
        external_input_identity=lean_code_identity(JOB_ID),
    )
