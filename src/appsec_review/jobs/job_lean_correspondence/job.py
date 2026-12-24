"""Compare each generated Lean model with its native code, or keep the record of an earlier round.

This job reads no claim, proposition or result, and decides nothing about a finding.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from functools import partial
import hashlib
import json
from pathlib import Path, PurePosixPath
import shutil
import time
from typing import Any

from appsec_review.runtime.configuration import configuration_snapshot
from appsec_review.interchange import GapCode, ProducerStatus, producer_gap
from appsec_review.jobs.artifacts import (
    CPP_CASE_MATERIAL,
    LEAN_COMPARISON_DISAGREEMENT,
    LEAN_COMPONENT_CONTRACT,
    LEAN_CORRESPONDENCE_ROUND_ITEMS,
    LEAN_CORRESPONDENCE_TOOL_IO,
    LEAN_DESCRIPTION_TESTS,
    LEAN_FUNCTION_CORRESPONDENCE,
    LEAN_MODEL_GENERATION_TOOL_IO,
    LEAN_MODEL_MANIFEST,
    LEAN_SNAPSHOT_INVENTORY,
)
from appsec_review.jobs.job_lean_model_generation.settings import JOB_ID as MODEL_JOB_ID, ModelGenerationSettings
from appsec_review.jobs.lean_code import lean_code_identity
from appsec_review.lean.compare.record import Harness
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.bundle import (
    INDEX_NAME,
    BundleIndex,
    CorrespondencePart,
    Opened,
    load_correspondence_part,
    open_files,
)
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.description_tests import ComparedPart
from appsec_review.lean.determination.identity import DocumentRef, Tool
from appsec_review.lean.determination.inventory import CallGraph, SnapshotInventory
from appsec_review.lean.determination.model import (
    DescriptionTests,
    FunctionCorrespondence,
    ModelDisagreement,
    ModelManifest,
)
from appsec_review.lean.determination.vocabulary import CorrespondenceLevel
from appsec_review.lean.extract.inventory import printable
from appsec_review.lean.images import LeanVersions
from appsec_review.runtime import Job, JobContext, TargetAccess, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import Artifact
from appsec_review.storage.atomic import canonical_json_sha256

from .broken import open_gaps
from .comparing import function_ids, names_for_callbacks, start_comparisons
from .correspond import Budget, ComponentRound, ComponentUpdate, Comparisons, round_gaps
from .saved import SavedModels
from .settings import JOB_ID, CorrespondenceSettings
from .shared import Origin, SharedComparisons

# The Lean text of ``lean_model_package`` is not read. It is generated again from the saved capture and
# must have the digest the manifest gives, so the published text would add nothing.
#: The capture names the sources and the build of the C++ job, which the native build here compiles again.
CONSUMES = (LEAN_COMPONENT_CONTRACT, LEAN_SNAPSHOT_INVENTORY, LEAN_MODEL_MANIFEST, LEAN_MODEL_GENERATION_TOOL_IO,
            CPP_CASE_MATERIAL)
PRODUCES = (LEAN_FUNCTION_CORRESPONDENCE, LEAN_DESCRIPTION_TESTS, LEAN_COMPARISON_DISAGREEMENT,
            LEAN_CORRESPONDENCE_ROUND_ITEMS, LEAN_CORRESPONDENCE_TOOL_IO)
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
    graph: CallGraph


def record_name(folder: str, name: str) -> str:
    return f"{folder}/{hashlib.sha256(name.encode()).hexdigest()[:20]}.json"


def _validate_input(context: JobContext, _result: Mapping[str, Any] | None) -> None:
    if not CorrespondenceSettings.from_mapping(context.config.settings).enabled:
        raise ValueError(f"{JOB_ID} is disabled")
    if {name: tuple(step.tasks) for name, step in context.config.steps.items()} != TOPOLOGY:
        raise ValueError(f"{JOB_ID} task configuration mismatch")


class _Round:
    """Everything this job reads."""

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
        self.graphs: dict[DocumentRef, CallGraph] = {}
        self.opened: Opened = {}
        self.saved = SavedModels(
            {row.relative_path: row.path for row in context.inputs(LEAN_MODEL_GENERATION_TOOL_IO)},
            Path(context.run_root))
        self.comparisons = SharedComparisons()
        self.versions = LeanVersions()
        self.receipts = 0
        self.differences, self.broken, self.unread = self._earlier()

    def component(self, folder: str, contract: ComponentContract) -> Component:
        manifest = next((row for row in self.manifests if row.contract == contract.ref), None)
        if manifest is None:
            raise LookupError("no model was generated for this contract")
        if not self.graphs:
            for row in self.context.inputs(LEAN_SNAPSHOT_INVENTORY):
                inventory = SnapshotInventory.from_mapping(row.read_json())
                self.graphs[inventory.ref] = CallGraph(inventory)
        if (graph := self.graphs.get(manifest.inventory)) is None:
            raise LookupError(f"inventory {manifest.inventory.id}, which the model was made from, is not published")
        return Component(folder, contract, manifest, graph)

    def previous(self, contract_id: str) -> CorrespondencePart | None:
        row = next((row for row in self.shared.previous_rounds if row.contract_id == contract_id), None)
        if row is None:
            return None
        return load_correspondence_part(Path(self.context.repository_root) / row.path, row.sha256, self.opened)

    def _earlier(self) -> tuple[tuple[ModelDisagreement, ...], tuple[DescriptionTests, ...], list[dict[str, Any]]]:
        """Where a model and its code differed in earlier rounds of any contract, their tests with a contradicted
        description, and a gap for each round that can't be read."""
        found: dict[DocumentRef, ModelDisagreement] = {}
        broken: dict[DocumentRef, DescriptionTests] = {}
        gaps = []
        for row in self.shared.previous_rounds:
            try:
                saved = open_files(Path(self.context.repository_root) / row.path, INDEX_NAME, BundleIndex.from_mapping,
                                   row.sha256)
                refs = (*saved.index.kept_disagreements, *saved.index.disagreements)
                tests = (*saved.index.kept_description_tests, *saved.index.description_tests)
                differed = dict(zip(refs, saved.many(ModelDisagreement, refs), strict=True))
                broken |= {ref: one for ref, one in zip(tests, saved.many(DescriptionTests, tests), strict=True)
                           if one.contradictions}
                found |= differed
            except Exception as error:  # noqa: BLE001 - the inputs of the other rounds are still wanted
                gaps.append(producer_gap(GapCode.INPUT_UNAVAILABLE, printable(
                    f"inputs on which a model and its code differed, or that broke a description, in the round of "
                    f"{row.contract_id} did not run again: {type(error).__name__}: {error}"),
                    unit_id=self.unit.unit_id, scope_id=row.contract_id))
        return tuple(found.values()), tuple(broken.values()), gaps

    def keep_receipt(self, folder: str, receipt: Path) -> None:
        if receipt.is_file():
            self.receipts += 1
            self.context.write_bytes(LEAN_CORRESPONDENCE_TOOL_IO, f"{folder}/receipts/{self.receipts:05d}.json",
                                     receipt.read_bytes())


@dataclass(frozen=True)
class _Part:
    """One component while its functions are compared, which can take more than one pass."""

    item: Component
    update: ComponentUpdate
    previous: CorrespondencePart | None
    harness: Harness
    scratch: Path

    def compare(self, budget: Budget) -> None:
        try:
            self.update.compare(budget)
        finally:
            shutil.rmtree(self.scratch, ignore_errors=True)


def _open(work: _Round, folder: str, contract: ComponentContract) -> _Part:
    context, settings, item = work.context, work.settings, work.component(folder, contract)
    saved = work.saved.capture(item.manifest.inventory)
    harness = Harness(saved.compiler, saved.image, settings.cases, settings.seed, settings.controls)
    state = DecisionState(item.contract, item.manifest, item.graph, {}, _NO_CHECKER, "0" * 64, harness.sha256)
    previous = work.previous(contract.contract_id)
    scratch = Path(work.unit.unit_root) / "work" / hashlib.sha256(folder.encode()).hexdigest()[:12]

    def start() -> Comparisons:
        return start_comparisons(
            state, harness, saved, work.saved.program(item.manifest),
            work.saved.compiled(folder, Path(work.unit.unit_root) / "no-compiled-models"), scratch,
            work.shared, Path(context.repository_root), Path(context.run_root), work.resolved,
            lambda receipt: work.keep_receipt(folder, receipt), work.versions)

    shared = work.comparisons.for_contract(
        Origin(contract.contract_id, folder), state, harness,
        lambda: names_for_callbacks(state, work.saved.program(item.manifest)))
    update = ComponentUpdate(
        state, harness, start, previous, shared, lambda sha256, text: context.write_text(
            LEAN_CORRESPONDENCE_TOOL_IO, f"{folder}/transcripts/{sha256}.jsonl", text),
        lambda: function_ids(item.manifest, work.saved.program(item.manifest)), work.differences, work.broken)
    return _Part(item, update, previous, harness, scratch)


def _publish(work: _Round, part: _Part, out: ComponentRound) -> list[dict[str, Any]]:
    """Write everything but the transcripts, which are there already. Returns the gaps."""
    context, item = work.context, part.item
    for name, record in sorted(out.records.items()):
        context.write_json(LEAN_FUNCTION_CORRESPONDENCE, record_name(item.folder, name), record.to_dict())
    for name, tests in sorted(out.described.items()):
        context.write_json(LEAN_DESCRIPTION_TESTS, record_name(item.folder, name), tests.to_dict())
    for name, difference in sorted(out.disagreements.items()):
        context.write_json(LEAN_COMPARISON_DISAGREEMENT, record_name(item.folder, name), difference.to_dict())
    context.write_json(LEAN_CORRESPONDENCE_ROUND_ITEMS, f"{item.folder}/{ROUND_ITEMS_NAME}", {
        "schema": LEAN_CORRESPONDENCE_ROUND_ITEMS.schema,
        "run_id": context.run_id,
        "contract": plain(item.contract.ref),
        "manifest": plain(item.manifest.ref),
        "previous_round": part.previous.round_id if part.previous else None,
        "native_environment_sha256": part.harness.sha256,
        "items": [plain(row) for row in out.items],
        "disagreements": [plain(row.ref) for _, row in sorted(out.disagreements.items())],
    })
    if out.notes:
        context.write_json(LEAN_CORRESPONDENCE_TOOL_IO, f"{item.folder}/notes.json", {"notes": list(out.notes)})
    contract_id = item.contract.contract_id
    return [*round_gaps(contract_id, out, work.unit.unit_id), *(
        producer_gap(GapCode.PRODUCER_REPORTED_GAP, printable(f"the evidence is weaker: {note}"),
                     unit_id=work.unit.unit_id, scope_id=contract_id) for note in out.notes)]


def _summary(contract_id: str, out: ComponentRound) -> dict[str, Any]:
    tested = sum(row.level is CorrespondenceLevel.TESTED for row in out.records.values())
    return {"contract_id": contract_id, "functions": len(out.records), "kept": len(out.kept), "tested": tested,
            "taken_over": len(out.taken),
            "disagreed": sum(row.tested is not None and row.tested.disagreed > 0 for row in out.records.values()),
            "repeated": sum(len(row.tested.rechecked) for row in out.records.values() if row.tested is not None),
            "unfinished": len(out.unfinished),
            "descriptions": len({row.assumption.id for row in out.described.values()}),
            "contradicted": len({row.assumption.id for row in out.described.values() if row.contradictions}),
            "records_sha256": canonical_json_sha256({name: row.ref.sha256 for name, row in out.records.items()}),
            "description_tests_sha256": canonical_json_sha256({name: row.ref.sha256 for name, row in out.described.items()}),
            "disagreements_sha256": canonical_json_sha256(
                {name: row.ref.sha256 for name, row in out.disagreements.items()})}


def _compare(unit: UnitContext) -> Mapping[str, Any]:
    started = time.monotonic()
    if not unit.job.inputs(LEAN_COMPONENT_CONTRACT):
        return {"terminal_status": ProducerStatus.NOT_APPLICABLE.value, "components": [], "gaps": []}
    work = _Round(unit)
    total, gaps, rows = work.settings.total_seconds, list(work.unread), []
    end = started + total
    parts: dict[str, _Part] = {}
    checked: list[ComparedPart] = []

    def budget(deadline: float) -> Budget:
        return Budget(deadline, total, work.settings.group_size)

    @contextmanager
    def alone(contract: ComponentContract) -> Iterator[None]:
        try:
            yield
        except Exception as error:  # noqa: BLE001 - the other components are still wanted
            parts.pop(contract.contract_id, None)
            gaps.append(producer_gap(
                GapCode.INPUT_UNAVAILABLE, printable(f"no correspondence records: {type(error).__name__}: {error}"),
                unit_id=unit.unit_id, scope_id=contract.contract_id))

    def take_over() -> None:
        for part in list(parts.values()):
            with alone(part.item.contract):
                part.update.take_over()

    def finish(part: _Part) -> None:
        out = part.update.finish(budget(end))
        gaps.extend(_publish(work, part, out))
        rows.append(_summary(part.item.contract.contract_id, out))
        checked.append(ComparedPart(part.item.contract, part.item.manifest, out.records, tuple(out.described.values())))

    for index, (folder, contract) in enumerate(work.contracts):
        # Time a component leaves unused passes on to the ones after it.
        now = time.monotonic()
        deadline = now + max(0.0, end - now) / (len(work.contracts) - index)
        with alone(contract):
            part = _open(work, folder, contract)
            part.compare(budget(deadline))
            if part.update.left:
                parts[contract.contract_id] = part
            else:
                finish(part)
    # The components after one can have compared what it still needs, and can have left time.
    take_over()
    for part in sorted(parts.values(), key=lambda part: len(part.update.waiting)):
        with alone(part.item.contract):
            part.compare(budget(end))
    take_over()
    for part in list(parts.values()):
        with alone(part.item.contract):
            finish(part)
    if not rows:
        raise RuntimeError(f"no component could be compared: {gaps[0]['reason']}")
    gaps += open_gaps(checked, work.broken, unit.unit_id)
    rows.sort(key=lambda row: row["contract_id"])
    if all(row["unfinished"] == row["functions"] for row in rows):
        # There is no result to keep, and what stops every comparison, such as a missing image, can be fixed.
        gaps = [{**gap, "retryable": gap["code"] == GapCode.PRODUCER_BLOCKED.value} for gap in gaps]
    return {
        "terminal_status": (ProducerStatus.COMPLETED_WITH_GAPS if gaps else ProducerStatus.SUCCEEDED).value,
        "components": rows,
        "gaps": gaps,
    }


def _documents(context: JobContext, folder: str, artifact: Artifact, read: Callable[[Any], Any]) -> list[Any]:
    return [read(json.loads(file.read_bytes())) for file in sorted((context.output_dir(artifact) / folder).glob("*.json"))]


def _validate_output(context: JobContext, result: Mapping[str, Any] | None) -> None:
    """Every record that was made is there, unchanged and in the published format."""
    if result is None:
        raise ValueError("the job returned nothing")
    expected = {row["contract_id"]: (row["records_sha256"], row["description_tests_sha256"], row["disagreements_sha256"])
                for row in result["outputs"][UNIT_ID]["components"]}
    found: dict[str, tuple[str, str, str]] = {}
    for path in sorted(context.output_dir(LEAN_CORRESPONDENCE_ROUND_ITEMS).glob(LEAN_CORRESPONDENCE_ROUND_ITEMS.pattern)):
        document = json.loads(path.read_bytes())
        if document["run_id"] != context.run_id:
            raise ValueError("the round items belong to another run")
        read = partial(_documents, context, path.parent.name)
        found[document["contract"]["id"]] = (
            canonical_json_sha256({row.function_id: row.ref.sha256 for row in read(
                LEAN_FUNCTION_CORRESPONDENCE, FunctionCorrespondence.from_mapping)}),
            canonical_json_sha256({row.tests_id: row.ref.sha256 for row in read(
                LEAN_DESCRIPTION_TESTS, DescriptionTests.from_mapping)}),
            canonical_json_sha256({row.disagreement_id: row.ref.sha256 for row in read(
                LEAN_COMPARISON_DISAGREEMENT, ModelDisagreement.from_mapping)}))
    if found != expected:
        raise ValueError("the published correspondence records are not the ones this job made")


def build_job() -> Job:
    units = (Unit(UNIT_ID, _compare),)
    return Job(
        JOB_ID, "lean_correspondence", UnitExecutor(units).execute, units=units,
        produces=PRODUCES, consumes=CONSUMES, target_access=TargetAccess.ACCEPTED_EVIDENCE,
        input_validators=(_validate_input,), output_validators=(_validate_output,),
        schema_identity=LEAN_FUNCTION_CORRESPONDENCE.schema,
        external_input_identity=lean_code_identity(JOB_ID),
    )
