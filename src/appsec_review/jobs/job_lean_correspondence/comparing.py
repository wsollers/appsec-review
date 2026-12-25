"""Set up the comparison library for one component."""
from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
import shutil
from typing import Any

from appsec_review.container_runtime.catalog import ContainerCatalog, ToolImage
from appsec_review.container_runtime.executor import (
    ContainerExecutor, ExecutionRequest, ExecutionResult, ImageMismatchError, ImageUnavailableError,
)
from appsec_review.jobs.job_lean_model_generation.settings import ModelGenerationSettings
from appsec_review.lean.compare.record import Harness
from appsec_review.lean.compare.run import Comparer, Comparison
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.model import ModelFunction, ModelManifest
from appsec_review.lean.extract import callbacks
from appsec_review.lean.extract.inventory import Program
from appsec_review.lean.extract.library import Key, LeanBuild, LeanBuildError
from appsec_review.lean.extract.manifest import (
    component_library, model_digest, scoped_functions, support_tool, translator_tool,
)
from appsec_review.lean.fleet import FleetExecutor, LeanFleetError
from appsec_review.lean.images import NATIVE_TOOL_ID, LeanVersions, native_catalog
from appsec_review.lean.runner import LeanContainerRunner
from appsec_review.lean.saved_capture import SavedCapture

from .correspond import ImageNotUsable, ModelMismatch
from .described import descriptions, readable
from .shared import Names

KeepReceipt = Callable[[Path], None]


class Images:
    """Tells work that stopped because of an image or the Lean fleet from all other failures.

    The type of the error is noted where it is raised, because the Lean runner reports every error as text.
    """

    def __init__(self) -> None:
        self.fault = ""

    @contextmanager
    def watched(self) -> Iterator[None]:
        self.fault = ""
        try:
            yield
        except Exception as error:
            if self.fault:
                raise ImageNotUsable(self.fault) from error
            raise


class _Recording(ContainerExecutor):
    """Hands over the receipt of every command, which the next command in the same folder overwrites."""

    def __init__(self, catalog: ContainerCatalog, run_root: Path, keep: KeepReceipt, images: Images) -> None:
        super().__init__(catalog, run_root)
        self._keep, self._images = keep, images

    def resolve_image(self, tool: ToolImage) -> str:
        try:
            return super().resolve_image(tool)
        except (ImageMismatchError, ImageUnavailableError) as error:
            self._images.fault = str(error)
            raise

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        try:
            result = super().execute(request)
        except LeanFleetError as error:
            self._images.fault = str(error)
            raise
        self._keep(self.run_root / result.receipt_path)
        return result


class _RecordingExecutor(_Recording):
    """For the native code, which is compiled and run in a container on this machine."""


class _RecordingFleetExecutor(_Recording, FleetExecutor):
    """For Lean, which runs on the server fleet."""


def copy_compiled(source: Path, folder: Path) -> int:
    """Copy compiled modules to a folder that can be written. ``LeanBuild`` checks each before using it."""
    count = 0
    for file in sorted((source / "out").rglob("*")) if (source / "out").is_dir() else ():
        if file.suffix in (".olean", ".stamp") and file.is_file() and not file.is_symlink():
            target = folder / file.relative_to(source)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(file, target)
            count += file.suffix == ".olean"
    return count


class LibraryComparisons:
    """Compares with ``Comparer``, after checking that it tests the models the manifest names."""

    def __init__(self, state: DecisionState, harness: Harness, program: Program, comparer: Comparer,
                 images: Images) -> None:
        self.state, self.harness, self.program, self.comparer = state, harness, program, comparer
        self.images = images

    def key(self, row: ModelFunction) -> Key:
        key = self.program.by_key.get(row.key)
        if key is None:
            raise ModelMismatch(f"the saved capture has no function {row.key}")
        if model_digest(self.comparer.library, key, self.state.manifest.support_library.sha256) != row.model_sha256:
            raise ModelMismatch("the comparison would test another model than the manifest names")
        return key

    def compare(self, unit: str, symbols: Sequence[str], again: Mapping[str, Sequence[str]]) -> list[Comparison]:
        harness = self.harness
        with self.images.watched():
            return self.comparer.compare(unit, symbols, harness.cases, harness.seed, harness.controls, again)

    @property
    def notes(self) -> Sequence[str]:
        return self.comparer.notes


def function_ids(manifest: ModelManifest, program: Program) -> dict[Key, str]:
    """The modeled functions by the compiled unit and linker name under which a comparison sees them run."""
    return {program.by_key[row.key]: row.function_id for row in manifest.functions
            if row.modeled and row.key in program.by_key}


def names_for_callbacks(state: DecisionState, program: Program) -> Names:
    """What the contract names for each function, as ``Comparer`` reads it from its library."""
    scoped, _ = scoped_functions(state.contract, state.graph)
    given = callbacks.given(state.contract, program, scoped)
    return lambda row: given(program.canonical(program.by_key[row.key])) if row.key in program.by_key else None


def start_comparisons(state: DecisionState, harness: Harness, saved: SavedCapture, program: Program, compiled: Path,
                      work: Path, shared: ModelGenerationSettings, repository_root: Path, run_root: Path,
                      resolved: Mapping[str, Any], keep: KeepReceipt, versions: LeanVersions) -> LibraryComparisons:
    """Check that the models can be made and run as they were, and return the comparison.

    ``compiled`` is the build folder of the generation job and ``work`` a scratch folder of this one.
    ``versions`` belongs to the whole job, so that Lean is asked for its version once and not for every component.
    """
    manifest = state.manifest
    if (manifest.translator, manifest.support_library) != (translator_tool(), support_tool()):
        raise ValueError("the models were made by another version of the generator")
    images = Images()
    executor = _RecordingExecutor(native_catalog(repository_root, saved.image), run_root, keep, images)
    runner = LeanContainerRunner(
        repository_root=repository_root, run_root=run_root, resolved_config=resolved, tool_id=shared.tool_id,
        memory=shared.memory, memory_swap=shared.memory_swap, lean_num_threads=shared.lean_num_threads,
        lean_memory_mb=shared.lean_memory_mb, lean_max_heartbeats=shared.lean_max_heartbeats,
        executor_factory=lambda catalog, root: _RecordingFleetExecutor(catalog, root, keep, images))
    with images.watched():
        executor.resolve_image(executor.catalog.tool(NATIVE_TOOL_ID))
        lean = versions.of(runner, work / "version")
        if lean != manifest.lean_toolchain:
            raise ImageNotUsable(f"the models were made for {manifest.lean_toolchain.version} in image "
                                 f"{manifest.lean_toolchain.sha256[:12]}, not for {lean.version} in image {lean.sha256[:12]}")
        copy_compiled(compiled, work / "lean")
        build = LeanBuild(runner, work / "lean")
        rejected = build.compile(["CxxModel.Harness"])
    if rejected:
        raise LeanBuildError(f"Lean rejected the support library: {next(iter(rejected.values()))[:600]}")
    known, silent = readable(descriptions(state).values())
    comparer = Comparer(component_library(state.contract, program, state.graph), saved.capture, executor, build, work / "native",
                        known, silent)
    return LibraryComparisons(state, harness, program, comparer, images)
