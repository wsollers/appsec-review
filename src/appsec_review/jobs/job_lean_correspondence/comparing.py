"""Set up the comparison library for one component."""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
import shutil
from typing import Any

from appsec_review.container_runtime.catalog import ContainerCatalog
from appsec_review.container_runtime.executor import ContainerExecutor, ExecutionRequest, ExecutionResult
from appsec_review.jobs.job_lean_model_generation.settings import ModelGenerationSettings
from appsec_review.lean.compare.record import Harness
from appsec_review.lean.compare.run import Comparer, Comparison
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.model import ModelFunction
from appsec_review.lean.extract.inventory import Program
from appsec_review.lean.extract.library import Key, LeanBuild, LeanBuildError, Library
from appsec_review.lean.extract.manifest import model_digest, support_tool, translator_tool
from appsec_review.lean.images import NATIVE_TOOL_ID, lean_toolchain, native_catalog
from appsec_review.lean.runner import LeanCommandOutcome, LeanContainerRunner
from appsec_review.lean.saved_capture import SavedCapture

from .correspond import ModelMismatch

KeepReceipt = Callable[[Path], None]


class _RecordingExecutor(ContainerExecutor):
    """Hands over the receipt of every command, which the next command in the same folder overwrites."""

    def __init__(self, catalog: ContainerCatalog, run_root: Path, keep: KeepReceipt) -> None:
        super().__init__(catalog, run_root)
        self._keep = keep

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        result = super().execute(request)
        self._keep(self.run_root / result.receipt_path)
        return result


def _first_words(file: Path) -> set[str]:
    return {line.split(" ", 1)[0] for line in file.read_text().splitlines() if line} if file.is_file() else set()


class CheckedBuild(LeanBuild):
    """Refuses a run of the models that left inputs without an answer.

    A deliberately wrong model without an answer would otherwise count as one nobody noticed.
    """

    def run(self, argv: Sequence[str]) -> LeanCommandOutcome:
        done = super().run(argv)
        if any("Driver.lean" in word for word in argv):
            lost = sum(len(_first_words(self.folder / f"cases{part}.txt") - _first_words(self.folder / f"model{part}.txt"))
                       for part in (0, 1))
            if lost:
                raise LeanBuildError(f"the models left {lost} inputs without a result ({done.status}): "
                                     f"{(done.stdout + done.stderr)[-1000:]}")
        return done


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

    def __init__(self, state: DecisionState, harness: Harness, program: Program, comparer: Comparer) -> None:
        self.state, self.harness, self.program, self.comparer = state, harness, program, comparer

    def key(self, row: ModelFunction) -> Key:
        key = self.program.by_key.get(row.key)
        if key is None:
            raise ModelMismatch(f"the saved capture has no function {row.key}")
        if model_digest(self.comparer.library, key, self.state.manifest.support_library.sha256) != row.model_sha256:
            raise ModelMismatch("the comparison would test another model than the manifest names")
        return key

    def compare(self, unit: str, symbols: Sequence[str]) -> list[Comparison]:
        harness = self.harness
        return self.comparer.compare(unit, symbols, harness.cases, harness.seed, harness.controls)


def start_comparisons(state: DecisionState, harness: Harness, saved: SavedCapture, program: Program, compiled: Path,
                      work: Path, shared: ModelGenerationSettings, repository_root: Path, run_root: Path,
                      resolved: Mapping[str, Any], keep: KeepReceipt) -> LibraryComparisons:
    """Check that the models can be made and run as they were, and return the comparison.

    ``compiled`` is the build folder of the generation job and ``work`` a scratch folder of this one.
    """
    manifest = state.manifest
    if (manifest.translator, manifest.support_library) != (translator_tool(), support_tool()):
        raise ValueError("the models were made by another version of the generator")
    executor = _RecordingExecutor(native_catalog(repository_root, saved.image), run_root, keep)
    executor.resolve_image(executor.catalog.tool(NATIVE_TOOL_ID))
    runner = LeanContainerRunner(
        repository_root=repository_root, run_root=run_root, resolved_config=resolved, tool_id=shared.tool_id,
        memory=shared.memory, memory_swap=shared.memory_swap, lean_num_threads=shared.lean_num_threads,
        lean_memory_mb=shared.lean_memory_mb, lean_max_heartbeats=shared.lean_max_heartbeats,
        executor_factory=lambda catalog, root: _RecordingExecutor(catalog, root, keep))
    lean = lean_toolchain(runner, work / "version")
    if lean != manifest.lean_toolchain:
        raise ValueError(f"the models were made for {manifest.lean_toolchain.version}, not for {lean.version} "
                         f"in image {lean.sha256[:12]}")
    copy_compiled(compiled, work / "lean")
    build = CheckedBuild(runner, work / "lean")
    if rejected := build.compile(["CxxModel.Harness"]):
        raise LeanBuildError(f"Lean rejected the support library: {next(iter(rejected.values()))[:600]}")
    comparer = Comparer(Library(program.project, program.canonical), saved.capture, executor, build, work / "native")
    return LibraryComparisons(state, harness, program, comparer)
