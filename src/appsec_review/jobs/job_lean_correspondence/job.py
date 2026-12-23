"""Compare each generated Lean model with its native code, or keep the record of an earlier round.

This job reads no claim, proposition or result, and decides nothing about a finding.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path, PurePosixPath
import shutil
import time
from typing import Any

from appsec_review.runtime.configuration import configuration_snapshot
from appsec_review.interchange import GapCode, ProducerStatus, producer_gap
from appsec_review.jobs.artifacts import (
    LEAN_COMPONENT_CONTRACT,
    LEAN_CORRESPONDENCE_ROUND_ITEMS,
    LEAN_CORRESPONDENCE_TOOL_IO,
    LEAN_FUNCTION_CORRESPONDENCE,
    LEAN_MODEL_GENERATION_TOOL_IO,
    LEAN_MODEL_MANIFEST,
    LEAN_SNAPSHOT_INVENTORY,
)
from appsec_review.jobs.job_lean_model_generation.settings import JOB_ID as MODEL_JOB_ID, ModelGenerationSettings
from appsec_review.lean.compare.record import Harness
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.bundle import CorrespondencePart, load_correspondence_part
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.identity import DocumentRef, Tool
from appsec_review.lean.determination.inventory import CallGraph, SnapshotInventory
from appsec_review.lean.determination.model import FunctionCorrespondence, ModelManifest
from appsec_review.lean.determination.vocabulary import CorrespondenceLevel
from appsec_review.lean.extract.boundary import with_boundary
from appsec_review.lean.extract.inventory import Program, printable
from appsec_review.lean.saved_capture import INDEX_NAME, SavedCapture, load_capture
from appsec_review.runtime import Job, JobContext, TargetAccess, Unit, UnitContext, UnitExecutor
from appsec_review.storage.atomic import canonical_json_sha256

from .comparing import start_comparisons
from .correspond import Budget, ComponentRound, Comparisons, round_gaps, update_component
from .settings import JOB_ID, CorrespondenceSettings

# The Lean text of ``lean_model_package`` is not read. It is generated again from the saved capture and
# must have the digest the manifest gives, so the published text would add nothing.
CONSUMES = (LEAN_COMPONENT_CONTRACT, LEAN_SNAPSHOT_INVENTORY, LEAN_MODEL_MANIFEST, LEAN_MODEL_GENERATION_TOOL_IO)
PRODUCES = (LEAN_FUNCTION_CORRESPONDENCE, LEAN_CORRESPONDENCE_ROUND_ITEMS, LEAN_CORRESPONDENCE_TOOL_IO)
TOPOLOGY = {"compare": ("function_correspondence",)}
UNIT_ID = "compare.function_correspondence"
ROUND_ITEMS_NAME = "correspondence-round-items.json"
#: Correspondence records do not depend on a proof checker, so none is named.
_NO_CHECKER = Tool("none", "0", "0" * 64)


@dataclass(frozen=True)
class Component:
    """One contract with the model made for it. ``folder`` is its name in every published artifact."""

    folder: str
    contract: ComponentContract
    manifest: ModelManifest
    inventory: SnapshotInventory


def record_name(folder: str, function_id: str) -> str:
    return f"{folder}/{hashlib.sha256(function_id.encode()).hexdigest()[:20]}.json"


def _validate_input(context: JobContext, _result: Mapping[str, Any] | None) -> None:
    if not CorrespondenceSettings.from_mapping(context.config.settings).enabled:
        raise ValueError(f"{JOB_ID} is disabled")
    if {name: tuple(step.tasks) for name, step in context.config.steps.items()} != TOPOLOGY:
        raise ValueError(f"{JOB_ID} task configuration mismatch")


class _Round:
    """Everything this job reads, and the captures already loaded."""

    def __init__(self, unit: UnitContext) -> None:
        self.unit, self.context = unit, unit.job
        context = unit.job
        self.settings = CorrespondenceSettings.from_mapping(context.config.settings)
        self.resolved = configuration_snapshot(context.run_root, context.resolved_config_sha256).document
        self.shared = ModelGenerationSettings.from_mapping(self.resolved["jobs"][MODEL_JOB_ID]["settings"])
        self.manifests = [ModelManifest.from_mapping(row.read_json()) for row in context.inputs(LEAN_MODEL_MANIFEST)]
        modeled = {row.contract: sum(function.modeled for function in row.functions) for row in self.manifests}
        # The smallest component goes first, so the time it leaves unused reaches the largest one.
        self.contracts = sorted(
            ((PurePosixPath(row.relative_path).parent.as_posix(), ComponentContract.from_mapping(row.read_json()))
             for row in context.inputs(LEAN_COMPONENT_CONTRACT)),
            key=lambda row: (modeled.get(row[1].ref, 0), row[1].contract_id))
        self.inventories = context.inputs(LEAN_SNAPSHOT_INVENTORY)
        self.files = {row.relative_path: row.path for row in context.inputs(LEAN_MODEL_GENERATION_TOOL_IO)}
        self.receipts = 0
        self._captures: dict[str, SavedCapture] = {}
        self._programs: dict[str, Program] = {}

    def component(self, folder: str, contract: ComponentContract) -> Component:
        manifest = next((row for row in self.manifests if row.contract == contract.ref), None)
        if manifest is None:
            raise LookupError("no model was generated for this contract")
        for row in self.inventories:
            inventory = SnapshotInventory.from_mapping(row.read_json())
            if inventory.ref == manifest.inventory:
                return Component(folder, contract, manifest, inventory)
        raise LookupError(f"inventory {manifest.inventory.id}, which the model was made from, is not published")

    def capture(self, inventory: DocumentRef) -> SavedCapture:
        """The build an inventory was made from. Loading one reads the whole source, so it is done once."""
        if inventory.sha256 not in self._captures:
            for name, path in self.files.items():
                if PurePosixPath(name).name != INDEX_NAME:
                    continue
                if json.loads(path.read_bytes()).get("inventory") == {"id": inventory.id, "sha256": inventory.sha256}:
                    self._captures[inventory.sha256] = load_capture(path.parent, self.context.run_root, inventory)
                    break
            else:
                raise LookupError(f"no saved capture belongs to inventory {inventory.id}")
        return self._captures[inventory.sha256]

    def program(self, item: Component) -> Program:
        """The compiled code, read with the boundary functions the component's models were made with."""
        inventory = item.manifest.inventory
        if inventory.sha256 not in self._programs:
            self._programs[inventory.sha256] = Program(self.capture(inventory).capture)
        return with_boundary(self._programs[inventory.sha256], [row.key for row in item.manifest.boundary_functions])

    def compiled(self, folder: str) -> Path:
        """Where the generation job left the compiled models. The folder need not exist."""
        prefix = f"{folder}/lean/"
        for name, path in self.files.items():
            if name.startswith(prefix):
                return path.parents[len(PurePosixPath(name[len(prefix):]).parts) - 1]
        return Path(self.unit.unit_root) / "no-compiled-models"

    def previous(self, contract_id: str) -> CorrespondencePart | None:
        row = next((row for row in self.shared.previous_rounds if row.contract_id == contract_id), None)
        if row is None:
            return None
        return load_correspondence_part(Path(self.context.repository_root) / row.path, row.sha256)

    def keep_receipt(self, folder: str, receipt: Path) -> None:
        if receipt.is_file():
            self.receipts += 1
            self.context.write_bytes(LEAN_CORRESPONDENCE_TOOL_IO, f"{folder}/receipts/{self.receipts:05d}.json",
                                     receipt.read_bytes())


def _publish(context: JobContext, item: Component, out: ComponentRound, previous: CorrespondencePart | None,
             harness: Harness, notes: list[str]) -> None:
    for name, record in sorted(out.records.items()):
        context.write_json(LEAN_FUNCTION_CORRESPONDENCE, record_name(item.folder, name), record.to_dict())
    context.write_json(LEAN_CORRESPONDENCE_ROUND_ITEMS, f"{item.folder}/{ROUND_ITEMS_NAME}", {
        "schema": LEAN_CORRESPONDENCE_ROUND_ITEMS.schema,
        "run_id": context.run_id,
        "contract": plain(item.contract.ref),
        "manifest": plain(item.manifest.ref),
        "previous_round": previous.round_id if previous else None,
        "native_environment_sha256": harness.sha256,
        "items": [plain(row) for row in out.items],
    })
    for sha256, text in sorted(out.transcripts.items()):
        context.write_text(LEAN_CORRESPONDENCE_TOOL_IO, f"{item.folder}/transcripts/{sha256}.jsonl", text)
    if notes:
        context.write_json(LEAN_CORRESPONDENCE_TOOL_IO, f"{item.folder}/notes.json", {"notes": notes})


def _component(work: _Round, item: Component, budget: Budget) -> tuple[ComponentRound, list[dict[str, Any]]]:
    context, settings = work.context, work.settings
    saved = work.capture(item.manifest.inventory)
    harness = Harness(saved.compiler, saved.image, settings.cases, settings.seed, settings.controls)
    state = DecisionState(item.contract, item.manifest, CallGraph(item.inventory), {}, _NO_CHECKER, "0" * 64,
                          harness.sha256)
    previous = work.previous(item.contract.contract_id)
    scratch = Path(work.unit.unit_root) / "work" / hashlib.sha256(item.folder.encode()).hexdigest()[:12]
    notes: list[str] = []

    def start() -> Comparisons:
        comparisons = start_comparisons(
            state, harness, saved, work.program(item), work.compiled(item.folder), scratch,
            work.shared, Path(context.repository_root), Path(context.run_root), work.resolved,
            lambda receipt: work.keep_receipt(item.folder, receipt))
        comparisons.comparer.notes = notes
        return comparisons

    try:
        out = update_component(state, harness, start, budget, previous)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    _publish(context, item, out, previous, harness, notes)
    gaps = round_gaps(item.contract.contract_id, out, work.unit.unit_id)
    gaps += [producer_gap(GapCode.PRODUCER_REPORTED_GAP, printable(f"the evidence is weaker: {note}"),
                          unit_id=work.unit.unit_id, scope_id=item.contract.contract_id) for note in notes]
    return out, gaps


def _summary(contract_id: str, out: ComponentRound) -> dict[str, Any]:
    tested = sum(row.level is CorrespondenceLevel.TESTED for row in out.records.values())
    return {"contract_id": contract_id, "functions": len(out.records), "kept": len(out.kept), "tested": tested,
            "disagreed": sum(row.tested is not None and row.tested.disagreed > 0 for row in out.records.values()),
            "unfinished": len(out.unfinished),
            "records_sha256": canonical_json_sha256({name: row.ref.sha256 for name, row in out.records.items()})}


def _compare(unit: UnitContext) -> Mapping[str, Any]:
    started = time.monotonic()
    if not unit.job.inputs(LEAN_COMPONENT_CONTRACT):
        return {"terminal_status": ProducerStatus.NOT_APPLICABLE.value, "components": [], "gaps": []}
    work = _Round(unit)
    total, gaps, rows = work.settings.total_seconds, [], []
    end = started + total
    for index, (folder, contract) in enumerate(work.contracts):
        # Time a component leaves unused passes on to the ones after it.
        now = time.monotonic()
        deadline = now + max(0.0, end - now) / (len(work.contracts) - index)
        try:
            item = work.component(folder, contract)
            out, found = _component(work, item, Budget(deadline, total, work.settings.group_size))
        except Exception as error:  # noqa: BLE001 - the other components are still wanted
            gaps.append(producer_gap(
                GapCode.INPUT_UNAVAILABLE, printable(f"no correspondence records: {type(error).__name__}: {error}"),
                unit_id=unit.unit_id, scope_id=contract.contract_id))
            continue
        gaps += found
        rows.append(_summary(contract.contract_id, out))
    if not rows:
        raise RuntimeError(f"no component could be compared: {gaps[0]['reason']}")
    if all(row["unfinished"] == row["functions"] for row in rows):
        # There is no result to keep, and what stops every comparison, such as a missing image, can be fixed.
        gaps = [{**gap, "retryable": gap["code"] == GapCode.PRODUCER_BLOCKED.value} for gap in gaps]
    return {
        "terminal_status": (ProducerStatus.COMPLETED_WITH_GAPS if gaps else ProducerStatus.SUCCEEDED).value,
        "components": rows,
        "gaps": gaps,
    }


def _validate_output(context: JobContext, result: Mapping[str, Any] | None) -> None:
    """Every record that was made is there, unchanged and in the published format."""
    if result is None:
        raise ValueError("the job returned nothing")
    expected = {row["contract_id"]: row["records_sha256"] for row in result["outputs"][UNIT_ID]["components"]}
    found: dict[str, str] = {}
    for path in sorted(context.output_dir(LEAN_CORRESPONDENCE_ROUND_ITEMS).glob(LEAN_CORRESPONDENCE_ROUND_ITEMS.pattern)):
        document = json.loads(path.read_bytes())
        if document["run_id"] != context.run_id:
            raise ValueError("the round items belong to another run")
        folder = context.output_dir(LEAN_FUNCTION_CORRESPONDENCE) / path.parent.name
        records = [FunctionCorrespondence.from_mapping(json.loads(file.read_bytes()))
                   for file in sorted(folder.glob("*.json"))]
        found[document["contract"]["id"]] = canonical_json_sha256({row.function_id: row.ref.sha256 for row in records})
    if found != expected:
        raise ValueError("the published correspondence records are not the ones this job made")


def build_job() -> Job:
    units = (Unit(UNIT_ID, _compare),)
    return Job(
        JOB_ID, "lean_correspondence", UnitExecutor(units).execute, units=units,
        produces=PRODUCES, consumes=CONSUMES, target_access=TargetAccess.ACCEPTED_EVIDENCE,
        input_validators=(_validate_input,), output_validators=(_validate_output,),
        schema_identity=LEAN_FUNCTION_CORRESPONDENCE.schema,
    )
