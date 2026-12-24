"""The compiled models and the native build of one component, opened when a claim first needs them."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
import shutil
from typing import Any, Generic, TypeVar

from appsec_review.jobs.artifacts import LEAN_DETERMINATION_TOOL_IO, LEAN_FACT_TOOL_IO, LEAN_MODEL_GENERATION_TOOL_IO
from appsec_review.jobs.job_lean_correspondence.comparing import LibraryComparisons, start_comparisons
from appsec_review.jobs.job_lean_correspondence.correspond import Harness
from appsec_review.jobs.job_lean_correspondence.saved import SavedModels
from appsec_review.jobs.job_lean_correspondence.settings import CorrespondenceSettings
from appsec_review.jobs.job_lean_model_generation.settings import JOB_ID as MODEL_JOB_ID, ModelGenerationSettings
from appsec_review.lean.determination import counterexample
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.acceptance import shared_classes
from appsec_review.lean.determination.checker import (
    Compiled,
    CompiledModel,
    ProofCheck,
    ProofChecker,
    ProofModule,
    Question,
    SharedModels,
)
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.counterexample import (
    BrokenDescription,
    Budget,
    Entry,
    FactInputs,
    SearchResult,
    SensitivityResult,
)
from appsec_review.lean.determination.facts import FactProof, FactStatement
from appsec_review.lean.determination.identity import Cost, Tool
from appsec_review.lean.determination.model import NativeBuild
from appsec_review.lean.determination.proposition import FrozenProposition, LeanStatement
from appsec_review.lean.determination.result import SatisfiabilityCheck
from appsec_review.lean.images import LeanVersions
from appsec_review.lean.saved_capture import SavedCapture
from appsec_review.runtime import UnitContext
from appsec_review.runtime.artifacts import ResolvedInput

from .inputs import Ground
from .measure import Meter


T = TypeVar("T")

#: Where each job that proves something keeps what was run for it.
TOOL_IO = {row.job: row for row in (LEAN_DETERMINATION_TOOL_IO, LEAN_FACT_TOOL_IO)}

#: Where the model job says what it did.
SUMMARY_NAME = "summary.json"


class ToolsUnavailable(RuntimeError):
    """The tools of a component could not be started. This says nothing about any claim."""


class _Opened(Generic[T]):
    """Something that is started once. A failure is kept, so that every claim does not try again."""

    def __init__(self, start: Callable[[], T]) -> None:
        self._start: Callable[[], T] | None = start
        self._problem = "it was not started"
        self._value: T | None = None

    def open(self) -> None:
        start, self._start = self._start, None
        if start is None:
            return
        try:
            self._value = start()
        except Exception as error:  # noqa: BLE001 - it only affects the claims of this component
            self._problem = f"{type(error).__name__}: {error}"

    def get(self) -> T:
        if self._value is None:
            raise ToolsUnavailable(self._problem)
        return self._value


class ComponentTools:
    """Searches and checks for the claims of one component.

    ``search`` and ``sensitivity`` share one comparer and must not run at the same time. ``prepare``,
    ``compile_module`` and ``check`` may, because the checker keeps their files apart.
    """

    def __init__(self, ground: Ground, start: Callable[[], LibraryComparisons], native: Callable[[], SavedCapture],
                 model: Callable[[], CompiledModel], checker: ProofChecker, budget: Budget) -> None:
        self.ground, self.checker, self.budget = ground, checker, budget
        self._native = native
        self._comparisons = _Opened(start)
        self._model = _Opened(model)

    def open_search(self) -> None:
        self._comparisons.open()

    def open_checker(self) -> None:
        self._model.open()

    def _question(self, claim: Claim, proposition: FrozenProposition,
                  entries: Iterable[tuple[str, LeanStatement]] = ()) -> counterexample.Question:
        comparisons, manifest = self._comparisons.get(), self.ground.component.manifest
        rows = {name: manifest.function(name) for name in proposition.stated_functions}
        missing = sorted(name for name, row in rows.items() if row is None)
        if missing:
            raise LookupError(f"the model has no function {missing[0]}")
        return counterexample.Question(
            comparisons.comparer, comparisons.key(rows[proposition.function_id]), claim, proposition,
            tuple(rows.values()), self.ground.component.contract,
            tuple(Entry(name, comparisons.key(manifest.function(name)), statement) for name, statement in entries),
            shared=shared_classes(claim, proposition, self.ground.state))

    def search(self, claim: Claim, proposition: FrozenProposition,
               entries: Iterable[tuple[str, LeanStatement]]) -> SearchResult:
        return counterexample.search(self._question(claim, proposition, entries), self.budget)

    def sensitivity(self, claim: Claim, proposition: FrozenProposition) -> SensitivityResult:
        return counterexample.sensitivity(self._question(claim, proposition), self.budget)

    def native_build(self, seen: BrokenDescription) -> NativeBuild:
        """The program in which the call was seen."""
        saved = self._native()
        return NativeBuild(saved.compiler, seen.arguments, saved.image.name, seen.binary_sha256)

    def allowed_input(self, statement: FactStatement) -> FactInputs:
        comparisons, row = self._comparisons.get(), self.ground.component.manifest.function(statement.function_id)
        if row is None:
            raise LookupError(f"the model has no function {statement.function_id}")
        return counterexample.allowed_input(comparisons.comparer, comparisons.key(row), statement, self.budget)

    def fact_proof(self, statement: FactStatement, done: ProofCheck, satisfiability: SatisfiabilityCheck | None,
                   settings_sha256: str, cost: Cost) -> FactProof:
        return self.checker.fact_proof(statement, done, satisfiability, settings_sha256, cost)

    def prepare(self, statement: FrozenProposition | FactStatement) -> Question:
        return self.checker.prepare(self._model.get(), statement)

    def check(self, question: Question, theorem: str, proof: Sequence[ProofModule]) -> ProofCheck:
        return self.checker.check(question, theorem, proof)

    def compile_module(self, question: Question | None, modules: Sequence[ProofModule]) -> Compiled:
        """Compile the last module. Without a question it may only use the model, so any proof can use it."""
        return self.checker.compile_module(question or self._model.get(), modules)


def _compiled_by_the_model_job(summary: ResolvedInput | None) -> tuple[Path, str]:
    """The folder with the modules it compiled, and the digest of their list from its own accepted result.

    A digest of the list as it lies there would fit any list.
    """
    if summary is None:
        raise ValueError(f"the model job left no {SUMMARY_NAME}")
    said = summary.read_json()
    models = said.get("compiled_models") if isinstance(said, dict) else None
    digest = models.get("index_sha256") if isinstance(models, dict) else None
    if not isinstance(digest, str):
        raise ValueError("the model job recorded no digest of what it compiled")
    return Path(summary.path).parent, digest


class Workshop:
    """Makes the tools of every component, times their containers and keeps their receipts."""

    def __init__(self, unit: UnitContext, resolved: Mapping[str, Any], budget: Budget, meter: Meter) -> None:
        job = unit.job
        self.unit, self.resolved, self.budget, self.meter = unit, resolved, budget, meter
        self.shared = ModelGenerationSettings.from_mapping(resolved["jobs"][MODEL_JOB_ID]["settings"])
        left = {row.relative_path: row for row in job.inputs(LEAN_MODEL_GENERATION_TOOL_IO)}
        self.saved = SavedModels({name: row.path for name, row in left.items()}, Path(job.run_root))
        self._summary = left.get(SUMMARY_NAME)
        self.checker = ProofChecker(Path(job.repository_root), Path(job.run_root), resolved)
        meter.watch(self.checker._runner, "lean")
        self.work = Path(unit.unit_root) / "work"
        compared = CorrespondenceSettings.from_mapping(resolved["jobs"]["job_lean_correspondence"]["settings"])
        self._limits = compared.cases, compared.seed, compared.controls
        self._receipts: dict[str, int] = {}
        self._versions = LeanVersions()
        self._models: SharedModels | None = None
        self._models_unusable: str | None = None
        shutil.rmtree(self.work, ignore_errors=True)

    def proof_checker(self) -> Tool:
        """The first call starts a container, so this has to come before any thread uses the checker."""
        return self.checker.tool

    def tools(self, ground: Ground) -> ComponentTools:
        return ComponentTools(ground, lambda: self._start(ground),
                              lambda: self.saved.capture(ground.component.manifest.inventory),
                              lambda: self._compile(ground), self.checker, self.budget)

    def _compile(self, ground: Ground) -> CompiledModel:
        component, package = ground.component, self.work / ground.folder / "package"
        for row in component.manifest.modules:
            path = package / row.path
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(component.modules[row.module], "utf-8", newline="")
        model = self.checker.compile_model(component.manifest, package, self._shared_models())
        self.unit.job.write_json(TOOL_IO[self.unit.job.config.job_id], f"{ground.folder}/taken-over-models.json", {
            "manifest": plain(component.manifest.ref), "index_sha256": model.index_sha256, "modules": model.taken_over})
        return model

    def _shared_models(self) -> SharedModels:
        """What the model job compiled. If that cannot be used, Lean compiles each model once for all components."""
        if self._models is None:
            try:
                self._models = self.checker.shared_models(*_compiled_by_the_model_job(self._summary))
            except (OSError, ValueError) as error:
                self._models_unusable = str(error)
                self._models = SharedModels()
        return self._models

    def compiled_models(self) -> dict[str, Any]:
        """How many modules of models Lean compiled for the proofs of this job, and how many it did not have to."""
        modules = (self._models or SharedModels()).modules
        return {"compiled": len(modules.places) - len(modules.reused), "reused": len(modules.reused),
                "previous_unusable": self._models_unusable}

    def _start(self, ground: Ground) -> LibraryComparisons:
        if not ground.compared:
            raise LookupError("this run did not compare the models of the component with the compiled code")
        manifest, job = ground.component.manifest, self.unit.job
        saved = self.saved.capture(manifest.inventory)
        harness = Harness(saved.compiler, saved.image, *self._limits)
        if harness.sha256 != ground.state.native_environment_sha256:
            raise LookupError("the models were compared with another compiler, image or test harness")
        return start_comparisons(
            ground.state, harness, saved, self.saved.program(manifest),
            self.saved.compiled(ground.folder, self.work / "no-compiled-models"),
            self.work / ground.folder / "compare", self.shared, Path(job.repository_root), Path(job.run_root),
            self.resolved, lambda receipt: self._keep(ground.folder, receipt), self._versions)

    def _keep(self, folder: str, receipt: Path) -> None:
        if receipt.is_file():
            data, number = receipt.read_bytes(), self._receipts.get(folder, 0) + 1
            self._receipts[folder] = number
            self.meter.receipt(data)
            self.unit.job.write_bytes(TOOL_IO[self.unit.job.config.job_id], f"{folder}/receipts/{number:05d}.json", data)

    def close(self) -> None:
        """Compiled modules are large. Their sources are inputs of this job or stored with each try."""
        shutil.rmtree(self.work, ignore_errors=True)
        shutil.rmtree(self.checker._work, ignore_errors=True)
