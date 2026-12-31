"""Where a saved run lies, how a job of the same run reads it, and what a later run is given."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath

from appsec_review.jobs.artifacts import LEAN_ROUND_BUNDLE, LEAN_RUN_RECORD
from appsec_review.lean.determination.bundle import Opened, RoundBundle, load_bundle
from appsec_review.lean.determination.run_record import RUN_NAME, RunRecord, SavedRun, load_run, previous_parts
from appsec_review.runtime.artifacts import sanitize_instance_slug
from appsec_review.runtime.job import JobContext

JOB_ID = "job_lean_round_record"
SETTINGS_NAME = "next-run.toml"
# Stands between the contract and the reason in the gaps of a run without any model.
NO_MODEL = " got no model: "
_SETTINGS = "jobs.job_lean_model_generation.settings"


def round_folder(contract_id: str) -> str:
    """The folder of a contract's round in ``lean_round_bundle``, as in ``lean_model_package``."""
    return sanitize_instance_slug(contract_id)


def read_saved(run_folder: Path, rounds_folder: Path | None) -> tuple[SavedRun, tuple[RoundBundle, ...]]:
    """The saved run and all of its rounds, checked against each other."""
    digest = hashlib.sha256((run_folder / RUN_NAME).read_bytes()).hexdigest()
    opened: Opened = {}
    run = load_run(run_folder, digest, opened)
    if rounds_folder is None and run.record.rounds:
        raise ValueError("the rounds of the run were not published")
    rounds = tuple(load_bundle(rounds_folder / round_folder(row.contract.id), row.sha256, opened)
                   for row in run.record.rounds) if rounds_folder is not None else ()
    previous_parts(run, rounds)
    return run, rounds


def published_run(context: JobContext) -> tuple[SavedRun, tuple[RoundBundle, ...]] | None:
    """What ``job_lean_round_record`` published in this run, or nothing if it saved no run.

    Its status and gaps then say why: no contract is for the target, none got a model, or the round could not
    be saved. In the last case the runtime leaves the folders of both artifacts empty.

    A later run uses the digests in its settings instead, through ``load_previous``.
    """
    runs, rounds = context.inputs(LEAN_RUN_RECORD), context.inputs(LEAN_ROUND_BUNDLE)
    if len(runs) > 1 or len(rounds) > 1:
        raise ValueError("this run has several run records")
    if not runs or not (Path(runs[0].path) / RUN_NAME).is_file():
        return None
    return read_saved(Path(runs[0].path), Path(rounds[0].path) if rounds else None)


def next_run_settings(record: RunRecord, sha256: str, run_path: PurePosixPath, rounds_path: PurePosixPath,
                      models: tuple[PurePosixPath, str] | None = None) -> str:
    """The settings with which a later run continues from this one, as TOML.

    The paths are those of this attempt, so they keep naming the same files. All lines belong together:
    without one of the rounds or without the run, some claims would be missing, and the next run refuses.
    Only ``models``, the compiled models with the digest of their list, can be left out. They just save time.
    """
    def entry(**values: str) -> str:
        return "{ " + ", ".join(f"{key} = {json.dumps(value)}" for key, value in values.items()) + " }"

    rounds = [f"  {entry(contract_id=row.contract.id, path=str(rounds_path / round_folder(row.contract.id)), sha256=row.sha256)},"
              for row in record.rounds]
    return "\n".join((
        f"# Continues from run {record.run_id}. Copy all of it into [{_SETTINGS}].",
        f"previous_run = {entry(path=str(run_path), sha256=sha256)}",
        *((f"previous_models = {entry(path=str(models[0]), sha256=models[1])}",) if models else ()),
        *(("previous_rounds = [", *rounds, "]") if rounds else ("previous_rounds = []",)), ""))
