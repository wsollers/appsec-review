"""Save the finished round of every contract, and the claims that none covers, for a later run.

The job runs no tool and asks no model. Which run a later one continues from is always named in its
settings by digest. Nothing here or there looks for the latest one.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path, PurePosixPath
from typing import Any

from appsec_review.interchange import GapCode, ProducerStatus, producer_gap
from appsec_review.jobs.artifacts import (
    LEAN_MAINTENANCE_ROUND,
    LEAN_NEXT_RUN_SETTINGS,
    LEAN_ROUND_BUNDLE,
    LEAN_RUN_RECORD,
)
from appsec_review.jobs.lean_code import lean_code_identity
from appsec_review.lean.contracts import validate_lean_document
from appsec_review.lean.determination.bundle import Opened, save_bundle
from appsec_review.lean.determination.reuse import UNFINISHED, count_undecided
from appsec_review.lean.determination.run_record import SavedRun, save_run
from appsec_review.lean.extract.inventory import printable
from appsec_review.runtime import Job, JobContext, TargetAccess, Unit, UnitContext, UnitExecutor

from .assemble import assemble
from .inputs import CONSUMES, compiled_models, continues_earlier, load_published, model_summary, nothing_modeled
from .records import JOB_ID, NO_MODEL, SETTINGS_NAME, next_run_settings, read_saved, round_folder
from .settings import RoundRecordSettings

PRODUCES = (LEAN_RUN_RECORD, LEAN_ROUND_BUNDLE, LEAN_MAINTENANCE_ROUND, LEAN_NEXT_RUN_SETTINGS)
TOPOLOGY = {"publish": ("round_record",)}
UNIT_ID = "publish.round_record"
ROOT = Path(__file__).resolve().parents[4]


def _validate_input(context: JobContext, _result: Mapping[str, Any] | None) -> None:
    if not RoundRecordSettings.from_mapping(context.config.settings).enabled:
        raise ValueError(f"{JOB_ID} is disabled")
    if {name: tuple(step.tasks) for name, step in context.config.steps.items()} != TOPOLOGY:
        raise ValueError(f"{JOB_ID} task configuration mismatch")


def _located(context: JobContext, folder: Path) -> PurePosixPath:
    """The path a later run is given: from the repository if the run lies there, else in full."""
    root, found = Path(context.repository_root).resolve(), folder.resolve()
    return PurePosixPath((found.relative_to(root) if found.is_relative_to(root) else found).as_posix())


def _gap(code: GapCode, reason: str, scope: str) -> dict[str, Any]:
    """Never retryable. A repeat with the same inputs would save the same again, or again nothing."""
    return producer_gap(code, printable(reason), unit_id=UNIT_ID, scope_id=scope, retryable=False)


def _gaps(run: SavedRun, unanswered: int) -> list[dict[str, Any]]:
    """What the saved run lacks."""
    record = run.record
    found = [_gap(GapCode.INPUT_UNAVAILABLE, f"{row.contract.id} has no round in this run: {row.explanation}",
                  row.contract.id) for row in record.without_round]
    found += [_gap(GapCode.INPUT_UNAVAILABLE, f"{row.unread_files} of {row.files} files of build profile "
                   f"{row.build_profile} did not compile, so this run says little about the claims",
                   row.build_profile) for row in record.builds if row.mostly_unread]
    found += [_gap(GapCode.INPUT_UNAVAILABLE, f"{row.job_id} did not finish" if row.status is None else
                   f"{row.job_id} ended {row.status.value} with {sum(item.count for item in row.gaps)} gaps", row.job_id)
              for row in record.jobs if not row.finished]
    if unanswered:
        found.append(_gap(GapCode.PRODUCER_REPORTED_GAP, f"{unanswered} claims are undecided because a tool failed or "
                          "the time ran out, not because of what the code does", "claims"))
    return found


def _nothing_saved(gaps: Iterable[dict[str, Any]]) -> dict[str, Any]:
    return {"terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value, "rounds": 0, "gaps": list(gaps)}


def record_round(unit: UnitContext) -> dict[str, Any]:
    context = unit.job
    summary = model_summary(context)
    if not summary["components"]:
        if unusable := summary["gaps"]:
            # A contract that cannot be read names no target, so it may be the one that is missing here.
            return _nothing_saved(_gap(GapCode.INPUT_UNAVAILABLE, f"This run found no contract for the target, and "
                                       f"{row['reason']}", row["scope_id"] or "contracts") for row in unusable)
        if continues_earlier(context):
            return _nothing_saved([_gap(GapCode.INPUT_UNAVAILABLE, "No contract is for this target, so the claims of "
                                        "the earlier run were not judged again", "contracts")])
        return {"terminal_status": ProducerStatus.NOT_APPLICABLE.value, "gaps": []}
    if lost := nothing_modeled(context, summary):
        # Nothing was judged, so there is nothing to save. The model job asks for the retry if one can help.
        return _nothing_saved(_gap(GapCode.INPUT_UNAVAILABLE, f"{row.contract.id}{NO_MODEL}{row.explanation}",
                                   row.contract.id) for row in lost)
    made = assemble(context.run_id, load_published(context, summary))
    opened: Opened = {}
    for row in made.rounds:
        folder = round_folder(row.contract_id)
        save_bundle(context.output_dir(LEAN_ROUND_BUNDLE) / folder, row, opened)
        context.write_json(LEAN_MAINTENANCE_ROUND, f"{folder}.json", row.record.to_dict())
    saved = save_run(context.output_dir(LEAN_RUN_RECORD), made.run, made.rounds, made.previous, opened)
    record, models = made.run.record, compiled_models(context)
    context.write_text(LEAN_NEXT_RUN_SETTINGS, SETTINGS_NAME, next_run_settings(
        record, saved.sha256, _located(context, context.output_dir(LEAN_RUN_RECORD)),
        _located(context, context.output_dir(LEAN_ROUND_BUNDLE)),
        None if models is None else (_located(context, models[0]), models[1])))
    results = [item for part in (*made.rounds, made.run.uncovered) for item in part.results]
    unanswered = sum(row.undecided_reason in UNFINISHED for row in results)
    gaps = _gaps(made.run, unanswered)
    if record.complete == bool(gaps):
        raise ValueError("the run record and the gaps of this job disagree about whether the run is complete")
    return {"terminal_status": (ProducerStatus.SUCCEEDED if record.complete else ProducerStatus.COMPLETED_WITH_GAPS).value,
            "run_record_sha256": saved.sha256, "rounds": len(made.rounds), "claims": len(results),
            "uncovered_claims": len(made.run.uncovered.results), "unanswered_claims": unanswered,
            "undecided": count_undecided(results),
            "complete": record.complete, "gaps": gaps}


def _job_status(_context: JobContext, result: Mapping[str, Any]) -> Mapping[str, Any]:
    """The unit executor reports a job that did not apply as a success, so its own word is put back."""
    if result["outputs"][UNIT_ID]["terminal_status"] == ProducerStatus.NOT_APPLICABLE:
        return {**result, "terminal_status": ProducerStatus.NOT_APPLICABLE.value}
    return result


def build_job(*, repository_root: Path = ROOT) -> Job:
    def validate_output(context: JobContext, result: Mapping[str, Any] | None) -> None:
        """Read everything back the way a later run does."""
        output = (result or {})["outputs"][UNIT_ID]
        if "run_record_sha256" not in output:
            return
        run, bundles = read_saved(context.output_dir(LEAN_RUN_RECORD), context.output_dir(LEAN_ROUND_BUNDLE))
        if run.ref.sha256 != output["run_record_sha256"] or run.record.run_id != context.run_id:
            raise ValueError("the saved run is not the one this job made")
        problems = validate_lean_document("lean-run-record.schema.json", run.record.to_dict(), repository_root)
        for row in bundles:
            problems += validate_lean_document("lean-maintenance-round.schema.json", row.record.to_dict(), repository_root)
        if problems:
            raise ValueError("saved record does not match its schema: " + "; ".join(problems[:8]))

    units = (Unit(UNIT_ID, record_round),)
    return Job(
        JOB_ID, "lean_round_record", UnitExecutor(units).execute, units=units,
        produces=PRODUCES, consumes=CONSUMES, target_access=TargetAccess.ACCEPTED_EVIDENCE,
        input_validators=(_validate_input,), output_validators=(validate_output,), result_transform=_job_status,
        schema_identity=LEAN_RUN_RECORD.schema,
        external_input_identity=lean_code_identity(JOB_ID),
    )
