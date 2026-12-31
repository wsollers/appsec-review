"""Read the stored artifacts this index is made from, and list what could not be read."""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Generic, TypeVar

from appsec_review.jobs.artifacts import (
    LEAN_COMPONENT_CONTRACT,
    LEAN_FORMALIZATION_COVERAGE,
    LEAN_FORMALIZATION_SUMMARY,
    LEAN_FUNCTION_CORRESPONDENCE,
    LEAN_MODEL_GENERATION_TOOL_IO,
    LEAN_MODEL_MANIFEST,
    LEAN_SNAPSHOT_INVENTORY,
)
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.inventory import SnapshotInventory
from appsec_review.lean.determination.model import FunctionCorrespondence, ModelManifest
from appsec_review.runtime.artifacts import Artifact, ResolvedInput
from appsec_review.storage.atomic import file_sha256

T = TypeVar("T")
Row = dict[str, Any]


@dataclass(frozen=True)
class Parsed(Generic[T]):
    """One record and the file it came from. ``folder`` is the artifact's folder for its component."""

    value: T
    source: Mapping[str, str]
    folder: str


def _left_by_failed_job(item: ResolvedInput, artifact: Artifact, only: str | None) -> bool:
    """Whether the runtime put this there because the job failed twice (``synthesize_degraded_job_artifacts``).

    It is a valid file without content, so reading it would look like an answer. An unreadable file is not one.
    """
    if item.path.is_dir():
        return not (item.path / (only or "")).is_file()
    if artifact.kind == "sqlite":
        try:
            with closing(item.connect_sqlite()) as database:
                return database.execute("SELECT 1 FROM coverage WHERE area = ? AND status = 'unavailable'",
                                        (f"{artifact.job}:{artifact.name}",)).fetchone() is not None
        except (OSError, ValueError, sqlite3.Error):
            return False
    content = item.path.read_bytes()
    if b'"degraded_after_retry_fault"' not in content:
        return False
    try:
        value = json.loads(content)
    except ValueError:
        return False
    return isinstance(value, dict) and value.get("degraded_after_retry_fault") is True


class Inputs:
    """The input files of one run. Every file opened and every file missing is kept for the index.

    ``failed`` says whether a job failed for good. ``failed_jobs`` are the ones among the jobs asked for so far.
    """

    def __init__(self, read: Callable[[Artifact], Sequence[ResolvedInput]], run_root: Path,
                 failed: Callable[[str], bool] = lambda _job: False) -> None:
        self._read, self._root, self._failed = read, Path(run_root).resolve(), failed
        self._files: dict[str, list[tuple[ResolvedInput, dict[str, str]]]] = {}
        self.sources: dict[str, Row] = {}
        self.gaps: list[Row] = []
        self.failed_jobs: set[str] = set()

    def gap(self, code: str, subject: str, detail: str) -> None:
        row = {"code": code, "subject": subject, "detail": detail}
        if row not in self.gaps:
            self.gaps.append(row)

    def files(self, artifact: Artifact, missing: str,
              only: str | None = None) -> list[tuple[ResolvedInput, dict[str, str]]]:
        """The files of one artifact, or its one file ``only``. ``missing`` is what stays unknown without them.

        For an artifact that is one folder, ``only`` is the file that lists everything else in it.
        """
        name = f"{artifact.job}/{artifact.name}"
        if name in self._files:
            return self._files[name]
        try:
            found = [row for row in self._read(artifact) if row.path.is_dir() or only in (None, row.relative_path)]
        except FileNotFoundError:
            found = []
        usable = [item for item in found if not _left_by_failed_job(item, artifact, only)]
        if len(usable) < len(found) or self._failed(artifact.job):
            self.failed_jobs.add(artifact.job)
            missing = f"its job failed: {missing}"
        rows = []
        for item in usable:
            path = (item.path / only if only is not None and item.path.is_dir() else item.path).resolve()
            relative = path.relative_to(self._root).as_posix() if self._root in path.parents else item.relative_path
            source = {"path": relative, "sha256": file_sha256(path)}
            self.sources[relative] = {**source, "job": artifact.job, "artifact": artifact.name,
                                      "instance": item.instance, "status": "read", "detail": None}
            rows.append((item, source))
        if not rows or len(usable) < len(found):
            self.sources[name] = {"path": name, "sha256": None, "job": artifact.job, "artifact": artifact.name,
                                  "instance": None, "status": "missing", "detail": missing}
            self.gap("missing_input", name, missing)
        self._files[name] = rows
        return rows

    def unreadable(self, source: Mapping[str, str], error: Exception) -> None:
        detail = f"{type(error).__name__}: {error}"[:1000]
        self.sources[source["path"]] |= {"status": "unreadable", "detail": detail}
        self.gap("unreadable_input", source["path"], detail)

    def parsed(self, artifact: Artifact, parse: Callable[[Any], T], missing: str,
               only: str | None = None) -> list[Parsed[T]]:
        rows = []
        for item, source in self.files(artifact, missing, only):
            try:
                value = parse(item.read_json())
            except Exception as error:  # noqa: BLE001 - one bad file must not hide the others
                self.unreadable(source, error)
                continue
            rows.append(Parsed(value, source, PurePosixPath(item.relative_path).parent.as_posix()))
        return rows


#: The first three depend on what can be read here. The others are the generation job's own words.
MODELED, NO_READABLE_MODEL, NOT_READABLE = "modeled", "no_readable_model", "not_readable"


@dataclass
class Component:
    """One contract, and the model made for it if there is one."""

    profile: str
    contract_id: str
    status: str
    reason: str | None = None
    contract: Parsed[ComponentContract] | None = None
    manifest: Parsed[ModelManifest] | None = None
    inventory: Parsed[SnapshotInventory] | None = None
    summary: Parsed[Mapping[str, Any]] | None = None
    correspondence: dict[str, Parsed[FunctionCorrespondence]] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.profile}/{self.contract_id}"

    @property
    def sources(self) -> list[Mapping[str, str]]:
        return [row.source for row in (self.contract, self.manifest, self.summary) if row is not None]


@dataclass
class LeanRecords:
    components: list[Component]
    inventories: list[Parsed[SnapshotInventory]]
    shipped: list[Parsed[Mapping[str, Any]]]
    shipped_summary: list[Parsed[Mapping[str, Any]]]
    #: Whether any comparison record was read. Without one, the missing input is the only gap to name.
    compared: bool

    @property
    def found(self) -> bool:
        return bool(self.components or self.inventories or any(row.value.get("files") for row in self.shipped))


def _mapping(value: Any) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError("expected a JSON object")
    return value


def _only_in_summary(summaries: Iterable[Parsed[Mapping[str, Any]]], known: set[tuple[str, str]]) -> list[Component]:
    """Components without a readable contract: failed, never started, or published in a form this code cannot read."""
    rows = []
    for summary in summaries:
        for row in summary.value.get("components", ()):
            key = str(row.get("build_profile")), str(row.get("contract_id"))
            if key in known:
                continue
            status, reason = str(row.get("status")), row.get("reason") or "it was not reached"
            if status == "generated":
                status, reason = NOT_READABLE, "a model was generated, but its contract is missing or unreadable here"
            rows.append(Component(*key, status, reason, summary=Parsed(row, summary.source, "")))
    return rows


def _match_correspondence(inputs: Inputs, components: Sequence[Component],
                          records: Sequence[Parsed[FunctionCorrespondence]]) -> None:
    by_model = {row.manifest.value.ref: row for row in components if row.manifest is not None}
    other = 0
    for record in records:
        component = by_model.get(record.value.model)
        if component is None:
            other += 1
        else:
            component.correspondence[record.value.function_id] = record
    if other:
        inputs.gap("correspondence_for_other_model", "job_lean_correspondence/lean_function_correspondence",
                   f"{other} comparison records are about a model that is not published in this run, so they are not used")


def load_lean(inputs: Inputs) -> LeanRecords:
    contracts = inputs.parsed(LEAN_COMPONENT_CONTRACT, ComponentContract.from_mapping,
                              "it is unknown which functions a contract covers")
    manifests = inputs.parsed(LEAN_MODEL_MANIFEST, ModelManifest.from_mapping,
                              "it is unknown which functions have a generated model")
    inventories = inputs.parsed(LEAN_SNAPSHOT_INVENTORY, SnapshotInventory.from_mapping,
                                "it is unknown which functions the analysed build has")
    summaries = inputs.parsed(LEAN_MODEL_GENERATION_TOOL_IO, _mapping,
                              "it is unknown whether a contract failed before anything was published for it",
                              only="summary.json")
    of_contract, by_ref = {}, {}
    for row in manifests:
        of_contract.setdefault(row.value.contract, row)
    for row in inventories:
        by_ref.setdefault(row.value.ref, row)
    components = []
    for contract in contracts:
        manifest = of_contract.get(contract.value.ref)
        inventory = by_ref.get(manifest.value.inventory) if manifest is not None else None
        components.append(Component(
            contract.value.build_profile, contract.value.contract_id,
            MODELED if manifest else NO_READABLE_MODEL,
            None if manifest else "the contract is published, but no readable model manifest belongs to it",
            contract, manifest, inventory))
        if manifest is not None and inventory is None:
            inputs.gap("inventory_not_published", components[-1].key,
                       f"the model was made from inventory {manifest.value.inventory.id}, which is not published here")
    components += _only_in_summary(summaries, {(row.profile, row.contract_id) for row in components})
    records = inputs.parsed(LEAN_FUNCTION_CORRESPONDENCE, FunctionCorrespondence.from_mapping,
                            "it is unknown how well any model matches the compiled code")
    _match_correspondence(inputs, components, records)
    shipped = inputs.parsed(LEAN_FORMALIZATION_COVERAGE, _mapping,
                            "it is unknown whether the target ships Lean of its own")
    summary = inputs.parsed(LEAN_FORMALIZATION_SUMMARY, _mapping,
                            "it is unknown whether the Lean the target ships was built and checked")
    return LeanRecords(sorted(components, key=lambda row: row.key), inventories, shipped, summary, bool(records))
