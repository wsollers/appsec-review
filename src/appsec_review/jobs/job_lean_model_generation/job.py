"""Generate Lean models of the components a contract names, and keep what did not change.

A failure loses only the component or build profile it happened in, and leaves a named gap.
"""
from __future__ import annotations

import json
import shutil
import time
import traceback
from collections import Counter, defaultdict
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import partial
from hashlib import sha256
from pathlib import Path
from typing import Any

from appsec_review.container_runtime.executor import ImageUnavailableError
from appsec_review.interchange import GapCode, ProducerStatus
from appsec_review.jobs.artifacts import (
    ANALYSIS_PLAN_DOCUMENTS,
    CPP_CASE_MATERIAL,
    CPP_PLAN_AND_SUMMARY,
    HISTORY_DOCUMENTS,
    LEAN_COMPONENT_CONTRACT,
    LEAN_CONTRACT_CHOICE,
    LEAN_GENERATED_SOURCES,
    LEAN_MODEL_GENERATION_TOOL_IO,
    LEAN_MODEL_MANIFEST,
    LEAN_MODEL_PACKAGE,
    LEAN_MODEL_ROUND_ITEMS,
    LEAN_MODEL_SOURCE_MAP,
    LEAN_OBJECT_ACCESS,
    LEAN_SNAPSHOT_INVENTORY,
    LEAN_SOURCE_REGIONS,
    LEAN_THREAD_ACCESS,
    REVIEW_INTAKE,
)
from appsec_review.jobs.cpp_index_scopes import IndexScope, accepted_cpp_scopes, project_prefix
from appsec_review.jobs.lean_code import lean_code_identity
from appsec_review.lean.determination._fields import is_source_path, plain
from appsec_review.lean.determination.answering import ContractChoice, choose_contracts
from appsec_review.lean.determination.bundle import Opened, RoundBundle, load_bundle
from appsec_review.lean.determination.changes import ReboundContract, rebind_contract
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.describing import LIBRARIES_DIR, pin_descriptions
from appsec_review.lean.determination.identity import DocumentRef, FileRef, SnapshotRef, Tool, source_of_unit, symbol_key
from appsec_review.lean.determination.inventory import CallGraph, SnapshotInventory
from appsec_review.lean.determination.library_sizes import check_sizes
from appsec_review.lean.determination.model import LinkedLibrary, ModelManifest, check_manifest
from appsec_review.lean.determination.object_access import ObjectAccess
from appsec_review.lean.determination.rounds import RoundItem
from appsec_review.lean.determination.searching import WantedNames
from appsec_review.lean.determination.thread_access import ThreadAccess
from appsec_review.lean.determination.upkeep import plan_upkeep
from appsec_review.lean.extract.boundary import blocking_functions, bounded_program
from appsec_review.lean.extract.build_difference import COVERING, BuildComparison
from appsec_review.lean.extract.capture import Capture, CaptureError
from appsec_review.lean.extract.compiled_modules import INDEX_NAME, CompiledModules, load_compiled
from appsec_review.lean.extract.contracts import names_ruled_out
from appsec_review.lean.extract.installed import Installed
from appsec_review.lean.extract.inventory import Key, Origins, Program, build_inventory
from appsec_review.lean.extract.library import LeanBuild, LeanBuildError, support_modules
from appsec_review.lean.extract.manifest import (
    BlockingFunction,
    ManifestError,
    ModelFacts,
    ModelPackage,
    Toolchain,
    build_manifest,
    component_library,
    scoped_functions,
)
from appsec_review.lean.extract.names_used import LibraryImports, NamesUsed, unmet
from appsec_review.lean.extract.thread_access import program_access
from appsec_review.lean.extract.uncaught import Exceptions, caught
from appsec_review.lean.fault_barrier import record_lean_gap, wrap_non_halting_unit
from appsec_review.lean.images import lean_toolchain
from appsec_review.lean.runner import LeanContainerRunner
from appsec_review.lean.saved_capture import save_capture
from appsec_review.observability.findings.target_identity import (
    ResolvedTargetIdentity,
    resolve_target_identity,
)
from appsec_review.runtime import Job, JobContext, TargetAccess, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import sanitize_instance_slug
from appsec_review.runtime.configuration import configuration_snapshot
from appsec_review.storage.atomic import atomic_json, file_sha256

from .alone import alone
from .built import built_programs
from .functions import Comparison, FunctionRow, counted, function_rows, new_elsewhere
from .named import doubts
from .other_code import OtherProjects, blocked, side
from .other_projects import Files, find_projects
from .project import (
    ContainerTools,
    NativeTools,
    Project,
    beginnings,
    choose_scope,
    compile_versions,
    files_all_missing,
    folder_identity,
    library_record,
    linked_from,
    open_project,
    origins_of,
    run_commit,
    select_contracts,
    snapshot_of,
    target_names,
)
from .rounds import measured_digests, never_called, outside_digests, round_items
from .settings import JOB_ID, ModelGenerationSettings
from .unlisted import unlisted_programs, unlisted_use

CONSUMES = (REVIEW_INTAKE, HISTORY_DOCUMENTS, ANALYSIS_PLAN_DOCUMENTS, CPP_PLAN_AND_SUMMARY, CPP_CASE_MATERIAL)
PRODUCES = (
    LEAN_COMPONENT_CONTRACT,
    LEAN_CONTRACT_CHOICE,
    LEAN_SNAPSHOT_INVENTORY,
    LEAN_OBJECT_ACCESS,
    LEAN_THREAD_ACCESS,
    LEAN_SOURCE_REGIONS,
    LEAN_GENERATED_SOURCES,
    LEAN_MODEL_MANIFEST,
    LEAN_MODEL_PACKAGE,
    LEAN_MODEL_SOURCE_MAP,
    LEAN_MODEL_ROUND_ITEMS,
    LEAN_MODEL_GENERATION_TOOL_IO,
)
TOPOLOGY = {"generate": ("component_models",)}
UNIT_ID = "generate.component_models"
COMPILER = "clang++-18"
ACCEPTED_PLAN = "accepted-analysis-plan.json"
# Failures of a tool or of the host. A file or a model that a compiler rejects is not one of them.
FIXED_BY_OPERATOR = (ImageUnavailableError, LeanBuildError, CaptureError, OSError)
# The plan for models and assumptions does not read the settings or environment of a decision.
NOT_A_DECISION = "0" * 64


@dataclass(frozen=True)
class LeanTools:
    """The runner that compiles the models, and the identity of the Lean it runs."""

    runner: Any
    tool: Tool


NativeFactory = Callable[[Path, Path], NativeTools]
LeanFactory = Callable[[Path, Path, ModelGenerationSettings, Path], LeanTools]
ScopeLoader = Callable[[Path], tuple[Any, Sequence[IndexScope], Mapping[str, str]]]


def container_lean(repository_root: Path, run_root: Path, settings: ModelGenerationSettings, folder: Path) -> LeanTools:
    resolved = run_root / "data" / "configuration" / "resolved.json"
    runner = LeanContainerRunner(
        repository_root=repository_root,
        run_root=run_root,
        resolved_config=json.loads(resolved.read_text(encoding="utf-8")) if resolved.is_file() else None,
        tool_id=settings.tool_id,
        memory=settings.memory,
        memory_swap=settings.memory_swap,
        lean_num_threads=settings.lean_num_threads,
        lean_memory_mb=settings.lean_memory_mb,
        lean_max_heartbeats=settings.lean_max_heartbeats,
    )
    return LeanTools(runner, lean_toolchain(runner, folder))


@dataclass(frozen=True)
class _Profile:
    """One compiled build profile, ready for its components."""

    program: Program
    graph: CallGraph
    origins: Origins
    chain: Toolchain
    exceptions: Exceptions
    installed: Installed
    uses: NamesUsed
    comparison: BuildComparison
    root: str
    others: OtherProjects
    #: Who can change what the facts of the contracts say. None if no contract has such a fact, or on a failure.
    access: ObjectAccess | None
    #: The programs that each compiled unit can be part of.
    programs_of: Mapping[str, tuple[str, ...]]
    #: What the previous rounds of the components are compared with, by the digest of their inventory.
    earlier: dict[str, Comparison] = field(default_factory=dict)
    #: The functions that the components have models of or reasons for.
    covered: set[str] = field(default_factory=set)

    def since(self, inventory: SnapshotInventory) -> Comparison:
        digest = inventory.ref.sha256
        if digest not in self.earlier:
            self.earlier[digest] = Comparison(CallGraph(inventory), self.graph)
        return self.earlier[digest]


@dataclass
class _Generation:
    unit: UnitContext
    settings: ModelGenerationSettings
    identity: ResolvedTargetIdentity
    native_factory: NativeFactory
    lean_factory: LeanFactory
    scope_loader: ScopeLoader
    components: dict[str, dict[str, Any]] = field(default_factory=dict)
    not_applicable: list[dict[str, Any]] = field(default_factory=list)
    #: What the previous rounds have in common, so that it is parsed once.
    opened: Opened = field(default_factory=dict)
    gaps: list[dict[str, Any]] = field(default_factory=list)
    folders: dict[tuple[str, str], str] = field(default_factory=dict)
    lean: LeanTools | None = None
    modules: CompiledModules = field(default_factory=CompiledModules)
    #: Why no compiled model of the earlier run could be used.
    models_unusable: str | None = None
    host_failures: list[str] = field(default_factory=list)
    new_functions: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    scopes: Sequence[IndexScope] = ()
    unavailable: Mapping[str, str] = field(default_factory=dict)
    plan: Mapping[str, Any] = field(default_factory=dict)
    left_out_sources: dict[str, dict[str, str]] = field(default_factory=dict)
    other_projects: dict[str, dict[str, Any]] = field(default_factory=dict)
    object_facts: dict[str, dict[str, Any]] = field(default_factory=dict)
    thread_facts: dict[str, dict[str, Any]] = field(default_factory=dict)

    @property
    def job(self) -> JobContext:
        return self.unit.job

    @property
    def run_root(self) -> Path:
        return Path(self.job.run_root)

    @property
    def repository(self) -> Path:
        return Path(self.job.repository_root)

    @property
    def tool_io(self) -> Path:
        return Path(self.job.output_dir(LEAN_MODEL_GENERATION_TOOL_IO))

    def gap(self, message: str, scope: str | None = None, code: GapCode = GapCode.PRODUCER_REPORTED_GAP,
            retryable: bool = False) -> None:
        record, _ = record_lean_gap(self.job, message, unit_id=UNIT_ID, scope_id=scope, code=code,
                                    category="model_generation", retryable=retryable)
        self.gaps.append(record.as_dict())

    def folder(self, kind: str, name: str) -> str:
        """The folder of a component or build profile. Two names never share one."""
        slug = sanitize_instance_slug(name)
        owner = self.folders.setdefault((kind, slug), name)
        if owner != name:
            raise ValueError(f"{kind} {name} and {kind} {owner} need the same folder {slug}")
        return slug

    def attempt(self, what: str, contracts: Sequence[ComponentContract], step: Callable[[], None]) -> None:
        """Run ``step``. If it fails, its components are reported as lost and the others continue."""
        try:
            step()
        except Exception as error:  # noqa: BLE001
            reason = f"{type(error).__name__}: {error}"
            folder = self.tool_io / "failures"
            folder.mkdir(parents=True, exist_ok=True)
            (folder / f"{len(list(folder.iterdir())):04d}.txt").write_text(traceback.format_exc(), encoding="utf-8")
            lost = [row for row in contracts if self.components[row.contract_id]["status"] != "generated"]
            for row in lost:
                self.lose(row, f"{what} failed: {reason}")
            if not lost:
                self.gap(f"{what} failed: {reason}")
            self.blame(error, f"{what}: {reason}")

    def lose(self, contract: ComponentContract, reason: str, code: GapCode = GapCode.OUTPUT_MISSING) -> None:
        self.components[contract.contract_id].update(status="failed", reason=reason[:4000])
        self.gap(f"component {contract.contract_id} has no model: {reason}", contract.contract_id, code)

    def leave_out(self, contract: ComponentContract, missing: Sequence[str]) -> None:
        """Later jobs report every component without a model, so a contract about other code is not one."""
        del self.components[contract.contract_id]
        self.not_applicable.append({
            "contract_id": contract.contract_id, "configured_contract": plain(contract.ref),
            "reason": f"the source of this run has none of its files: {', '.join(missing)}"[:4000]})

    def blame(self, error: Exception, what: str) -> None:
        if isinstance(error, FIXED_BY_OPERATOR):
            self.host_failures.append(what)

    def ask_for_a_retry(self) -> None:
        """Only a job without any model is worth repeating. A repeat makes every later Lean job run again."""
        if self.host_failures and all(row["status"] != "generated" for row in self.components.values()):
            self.gap(f"no component has a model because a tool or the host failed; resume the run after fixing it: "
                     f"{self.host_failures[0]}", code=GapCode.OUTPUT_MISSING, retryable=True)

    def publish_choice(self, choice: ContractChoice) -> None:
        """Publish who answers for functions that several contracts list, with a gap where none of them does."""
        self.job.write_json(LEAN_CONTRACT_CHOICE, "contract-choice.json", choice.to_dict())
        unanswered: dict[tuple[str, ...], list[str]] = defaultdict(list)
        for row in choice.shared_functions:
            if row.answered_by is None:
                unanswered[tuple(item.contract_id for item in row.listed_by)].append(row.qualified_name)
        for contracts, functions in sorted(unanswered.items()):
            more = f" and {len(functions) - 3} more" * (len(functions) > 3)
            self.gap(f"no contract answers for {len(functions)} function{'s' * (len(functions) > 1)} that several "
                     f"contracts list, because {choice.no_answer(contracts)}. Functions: {', '.join(functions[:3])}{more}")

    # Build profiles

    def generate(self, contracts: Sequence[ComponentContract]) -> None:
        for contract in contracts:
            self.components[contract.contract_id] = {
                "contract_id": contract.contract_id, "configured_contract": plain(contract.ref),
                "build_profile": contract.build_profile, "status": "not_started"}
        try:
            _, scopes, unavailable = self.scope_loader(self.run_root)
            self.scopes, self.unavailable, self.plan = scopes, unavailable, self.accepted_plan()
        except (OSError, ValueError) as error:
            for contract in contracts:
                self.lose(contract, f"the C++ build output cannot be used: {error}", GapCode.INPUT_UNAVAILABLE)
            self.blame(error, f"the C++ build output: {error}")
            return
        for case, reason in sorted(unavailable.items()):
            self.gap(f"C++ project {case} was not built: {reason}", case, GapCode.INPUT_UNAVAILABLE)
        profiles: dict[str, list[tuple[IndexScope, ComponentContract]]] = defaultdict(list)
        for contract in contracts:
            if missing := files_all_missing(scopes, contract):
                self.leave_out(contract, missing)
                continue
            try:
                scope = choose_scope(scopes, contract)
            except ValueError as error:
                self.lose(contract, str(error), GapCode.INPUT_UNAVAILABLE)
                continue
            profiles[contract.build_profile].append((scope, contract))
        for name, rows in sorted(profiles.items()):
            scope = rows[0][0]
            for other, contract in rows:
                if other.scope_id != scope.scope_id:
                    self.lose(contract, f"build profile {name} is already used for C++ project {scope.scope_id}, "
                                        f"and this component is in {other.scope_id}")
            here = [contract for other, contract in rows if other.scope_id == scope.scope_id]
            self.attempt(f"build profile {name}", here, partial(self.profile, name, scope, here))

    def accepted_plan(self) -> Mapping[str, Any]:
        for row in self.job.require_inputs(ANALYSIS_PLAN_DOCUMENTS):
            if row.path.name == ACCEPTED_PLAN:
                return dict(row.read_json())
        raise ValueError(f"the analysis plan has no {ACCEPTED_PLAN}")

    def profile(self, name: str, scope: IndexScope, contracts: Sequence[ComponentContract]) -> None:
        folder = self.folder("build profile", name)
        saved, work = self.tool_io / folder, Path(self.unit.unit_root) / folder
        try:
            self.compiled(name, folder, saved, work, scope, contracts)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def compiled(self, name: str, folder: str, saved: Path, work: Path, scope: IndexScope,
                 contracts: Sequence[ComponentContract]) -> None:
        native = self.native_factory(self.repository, self.run_root)
        project = open_project(scope, saved)
        if project.headers_only:
            self.left_out_sources[name] = dict(project.headers_only)
        built_code = compile_versions(native, project, work)
        captured, programs_of = built_code.captured, built_code.programs(project.outputs)
        program, origins = Program(captured), origins_of(project, native.image)
        if program.incomplete:
            (path, reason), *others = sorted(program.incomplete.items())
            more = (f". The {len(others)} other{'s' * (len(others) > 1)} are in incomplete_units of "
                    f"{LEAN_SNAPSHOT_INVENTORY.name}/{folder}/snapshot-inventory.json") if others else ""
            self.gap(f"{len(program.incomplete)} of {len(set(map(source_of_unit, captured.units)))} files did not compile for build profile {name}, "
                     f"so nothing that rests on code can be kept this round. {path}: {reason}{more}", name,
                     GapCode.PRODUCER_FAILED)
        snapshot = snapshot_of(contracts[0].snapshot.target, self.identity)
        inventory = build_inventory(program, snapshot, name, origins,
                                    f"inventory:{snapshot.target}:{name}:{snapshot.snapshot_id[:12]}")
        regions = native.regions(captured, work / "regions")
        inventory = replace(inventory, generated_sources=self.publish_generated(
            folder, project, {*map(source_of_unit, captured.units), *regions.files,
                              *(place.source_path for row in inventory.functions for place in row.written_at)}),
            file_versions=built_code.versions(project.outputs))
        self.job.write_json(LEAN_SNAPSHOT_INVENTORY, f"{folder}/snapshot-inventory.json", inventory.to_dict())
        self.job.write_json(LEAN_SOURCE_REGIONS, f"{folder}/source-regions.json", {
            "schema": LEAN_SOURCE_REGIONS.schema, "snapshot": plain(snapshot), "build_profile": name,
            "inventory": plain(inventory.ref), **regions.to_dict()})
        compiler = _compiler(captured, native)
        save_capture(saved / "capture", captured, inventory.ref, compiler, native.image, self.run_root)
        if len(program.incomplete) == len(captured.units):
            raise ValueError("no compile unit could be compiled")
        if self.lean is None:
            self.lean = self.lean_factory(self.repository, self.run_root, self.settings, self.tool_io / "lean-version")
            self.take_compiled(self.lean.tool)
        graph = CallGraph(inventory)
        libraries: list[LinkedLibrary] = []
        self.attempt(f"finding the library files for build profile {name}", (),
                     lambda: libraries.extend(native.libraries(project, program, work / "libraries")))
        imports: list[LibraryImports | str] = []
        asked = WantedNames.of(row for contract in contracts for row in contract.assumptions)
        names = replace(asked, used=tuple(sorted({*asked.used, *names_ruled_out()})))
        linked = built_programs(project.outputs, {row.main_path for contract in contracts for row in contract.programs},
                               names.defined) if names.defined else {}
        needs = {soname for files in linked.values() for file in files for soname in file.needs}
        self.attempt(f"reading what the libraries of build profile {name} use", (),
                     lambda: imports.append(native.imports(project, program, names, work / "imports", needs)))
        atomic_json(saved / "libraries.json",
                    library_record(project, native.image, libraries, imports[0] if imports else None, linked))
        access: list[ObjectAccess | None] = []
        self.attempt(f"following the objects of build profile {name}", (),
                     lambda: access.append(self.follow_objects(folder, program, graph, contracts)))
        exceptions = Exceptions(program, graph, origins)
        ready = _Profile(program, graph, origins, Toolchain(compiler, self.lean.tool, native.image), exceptions,
                         Installed(linked_from(project, native.image), tuple(libraries)),
                         NamesUsed(exceptions, imports[0] if imports else "they could not be read", linked),
                         BuildComparison(built_code.commands, project.recorded,
                                         lambda commands: native.front_end(project, commands, work / "as-built")),
                         scope.root, self.others(scope, project, native, work, graph, origins, libraries, contracts, snapshot),
                         access[0] if access else None, programs_of)
        for contract in contracts:
            ready.covered.update(symbol_key(row.linkage_name, row.unit) for row in contract.functions)
            self.attempt(f"component {contract.contract_id}", [contract], partial(self.component, contract, ready))
        self.other_projects[name] = ready.others.report()
        for error in ready.others.errors:
            self.blame(error, f"the other projects of build profile {name}: {error}")
        if ready.earlier:
            self.report_new_functions(name, ready)

    def publish_generated(self, folder: str, project: Project, used: Collection[str]) -> tuple[FileRef, ...]:
        """The text of the files of the build that the program has code from, since no checkout has them."""
        published = []
        for path in sorted(row for row in used if row in project.generated and is_source_path(row)):
            content = (project.source_root / path).read_bytes()
            self.job.write_bytes(LEAN_GENERATED_SOURCES, f"{folder}/{path}", content)
            published.append(FileRef(path, sha256(content).hexdigest()))
        return tuple(published)

    def others(self, scope: IndexScope, project: Project, native: NativeTools, work: Path, graph: CallGraph, origins: Origins,
               libraries: Sequence[LinkedLibrary], contracts: Sequence[ComponentContract], snapshot: SnapshotRef) -> OtherProjects:
        """The other C++ projects of the target, which may compile the same files in another way."""
        paths = {row["target_path"]: other.case_root / "source" / row["target_path"].removeprefix(project_prefix(other.root))
                 for other in self.scopes for row in other.files}
        own = (*(row["target_path"] for row in scope.files), *project.generated)
        paths.update({path: project.source_root / path for path in own})
        return OtherProjects(find_projects(self.plan, self.scopes, self.unavailable, scope), scope,
                             project.source_root, side(graph, libraries, origins), contracts, snapshot, Files(paths), native,
                             self.settings.other_projects_tool_id, work / "other-projects")

    def follow_objects(self, folder: str, program: Program, graph: CallGraph,
                       contracts: Sequence[ComponentContract]) -> ObjectAccess | None:
        """Publish who can change what the facts of these contracts say about an object, and what other threads can write."""
        # An answer counts only for the text of a fact as published. Later pinning changes only library functions,
        # and a fact about an object does not rest on those.
        moved = [rebind_contract(contract, graph, {}).contract for contract in contracts]
        profile, settings = graph.inventory.build_profile, self.settings
        found, threads = program_access(
            program, graph, moved, graph.inventory.inventory_id.removeprefix("inventory:"),
            alone=lambda step: alone(step, settings.program_seconds, settings.program_memory_mb),
            report=lambda reason: self.gap(f"for build profile {profile}, nothing is known about who changes an object or which "
                                           f"thread writes what in one of the programs: {reason}"[:4000], profile))
        if found is not None:
            document = found.to_dict()
            ObjectAccess.from_mapping(document)
            self.job.write_json(LEAN_OBJECT_ACCESS, f"{folder}/object-access.json", document)
            self.object_facts[profile] = {
                "facts": len(found.facts), "answered": sum(not row.obstacles for row in found.facts),
                "obstacles": dict(Counter(reason for row in found.facts for reason in row.obstacles))}
        if threads is not None:
            document = threads.to_dict()
            ThreadAccess.from_mapping(document)
            self.job.write_json(LEAN_THREAD_ACCESS, f"{folder}/thread-access.json", document)
            asked = [(program, row) for program in threads.programs for row in program.functions]
            self.thread_facts[profile] = {
                "programs": len(threads.programs), "followed": sum(not row.obstacles for row in threads.programs),
                "obstacles": dict(Counter(reason for row in threads.programs for reason in row.obstacles)),
                "functions": len(asked), "without_writes_by_others": sum(
                    not (row.contested or row.unknown or program.unknown) for program, row in asked)}
        return found

    def report_new_functions(self, name: str, profile: _Profile) -> None:
        """New code of the target that nobody would notice, because no contract has it."""
        new = new_elsewhere(profile.graph, profile.earlier.values(), profile.covered)
        self.new_functions[name] = new
        if new:
            shown = ", ".join(f"{row['name']} ({row['source_path']}:{row['start_line']})" for row in new[:20])
            more = f" and {len(new) - 20} more" * (len(new) > 20)
            count = f"{len(new)} functions" if len(new) > 1 else "a function"
            self.gap(f"build profile {name} has {count} that the previous round did not have and that no component "
                     f"names, so nothing is known about {'them' if len(new) > 1 else 'it'}: {shown}{more}")

    # Components

    def component(self, contract: ComponentContract, profile: _Profile) -> None:
        started = time.monotonic()
        name, folder = contract.contract_id, self.folder("component", contract.contract_id)
        extra = next((row.functions for row in self.settings.boundary_functions if row.contract_id == name), ())
        program = bounded_program(contract, profile.program, extra)
        blocking = blocking_functions(contract, program, profile.graph)
        package, rebound = self.model(name, folder, contract, program, profile, blocking)
        manifest = replace(package.manifest, build=replace(package.manifest.build, project=profile.root),
                           other_builds=profile.others.rows(package.manifest),
                           fact_access=None if profile.access is None else tuple(
                               row for row in profile.access.facts if row.contract_id == name))
        if problems := check_manifest(manifest, rebound.contract):
            raise ValueError("; ".join(problems))
        document = manifest.to_dict()
        ModelManifest.from_mapping(document)  # Later jobs read it like this, so an error has to show here.
        items, functions = self.compare(rebound.contract, manifest, profile)

        job = self.job
        for module, text in sorted({**support_modules(), **package.modules, **package.starts}.items()):
            job.write_text(LEAN_MODEL_PACKAGE, f"{folder}/{module.replace('.', '/')}.lean", text)
        job.write_json(LEAN_COMPONENT_CONTRACT, f"{folder}/component-contract.json", rebound.contract.to_dict())
        job.write_json(LEAN_MODEL_SOURCE_MAP, f"{folder}/model-source-map.json", {
            "schema": LEAN_MODEL_SOURCE_MAP.schema, "manifest": plain(manifest.ref), "sites": plain(package.sites)})
        job.write_json(LEAN_MODEL_MANIFEST, f"{folder}/model-manifest.json", document)
        if items is not None:
            job.write_json(LEAN_MODEL_ROUND_ITEMS, f"{folder}/model-round-items.json", items)

        unmodeled = [row for row in manifest.functions if not row.modeled]
        if unmodeled:
            self.gap(f"{len(unmodeled)} of {len(manifest.functions)} functions of component {name} have no model; "
                     f"the manifest gives each reason: {', '.join(row.function_id for row in unmodeled)}", name)
        if blocking:
            named = sorted({str(row) for rows in blocking.values() for row in rows})
            self.gap(f"{len(blocking)} functions of component {name} have no model only because they need compiled "
                     f"functions outside its contract: {', '.join(named)}", name)
        for row in manifest.boundary_functions:
            if text := row.doubt:
                self.gap(f"Component {name}: {text}", name)
        for text in (*caught(rebound.contract, manifest), *doubts(rebound.contract, program, profile.graph),
                     *unmet(rebound.contract, manifest), *never_called(rebound.contract, profile.graph),
                     *blocked(manifest.other_builds or ())):
            self.gap(f"Component {name}: {text}", name)
        unlisted = unlisted_programs(rebound.contract, profile.program, profile.graph, profile.programs_of)
        if text := unlisted_use(unlisted):
            self.gap(f"Component {name}: {text}", name)
        self.components[name].update(
            status="generated", contract=plain(rebound.contract.ref), manifest=plain(manifest.ref),
            boundary_functions=plain(manifest.boundary_functions),
            exceptions_end_program={row.program_id: [name for item in row.functions if item.ends_at_once
                                                     for name in (item.function_id, *item.assumption_ids) if name]
                                    for row in manifest.uncaught_exceptions},
            unlisted_programs=unlisted, functions=len(manifest.functions), seconds=round(time.monotonic() - started, 1),
            not_modeled=[{"function_id": row.function_id, "reason": plain(row.not_modeled_reason),
                          "detail": row.not_modeled_detail,
                          "blocked_by": plain(tuple(blocking.get(row.function_id, ())))} for row in unmodeled],
            lines_not_updated=list(rebound.missing_functions),
            several_versions=list(rebound.several_versions),
            changed_assumptions=[row.assumption_id for row in rebound.changed_assumptions],
            round=dict(sorted(Counter(f"{row['kind']}:{row['disposition']}"
                                      for row in (items or {}).get("items", ())).items())),
            since_previous_round=None if functions is None else counted(functions))
        profile.covered.update(row.key for row in manifest.functions)

    def model(self, name: str, folder: str, contract: ComponentContract, program: Program, profile: _Profile,
              blocking: Mapping[str, Sequence[BlockingFunction]]) -> tuple[ModelPackage, ReboundContract]:
        """Generate the models and compile them. A function Lean rejects is listed as not modeled."""
        assert self.lean is not None
        library = component_library(contract, program, profile.graph)
        facts = ModelFacts(library, profile.graph)
        different: dict[Key, str] = {}

        def make(moved: ComponentContract, **rejected: Mapping[str, str]) -> ModelPackage:
            return build_manifest(program, profile.graph, moved, profile.chain, profile.origins, f"manifest:{name}",
                                  library=library, blocking=blocking, exceptions=profile.exceptions,
                                  installed=profile.installed, different=different, uses=profile.uses, facts=facts,
                                  **rejected)

        rebound = rebind_contract(contract, profile.graph, {})
        package = make(rebound.contract)
        compared = {row.key for row in package.manifest.functions if row.modeled}
        different.update(self.unlike_the_build(name, rebound.contract, package.manifest, program, profile))
        if different:
            package = make(rebound.contract)
        # Only the generator knows which library functions a model uses and which copy, so the contract is
        # pinned after it.
        described = pin_descriptions(contract, package.manifest)
        check_sizes(described, (unit.module for unit in program.project.units.values()))
        pinned = rebind_contract(described, profile.graph, measured_digests(
            described, package.manifest, profile.graph, profile.installed))
        if pinned.contract != rebound.contract:
            rebound, package = pinned, make(pinned.contract)
        if new := sorted({row.key for row in package.manifest.functions if row.modeled} - compared):
            raise ValueError(f"{new[0]} has a model that was not compared with the build")
        build = LeanBuild(self.lean.runner, self.tool_io / folder / "lean")
        build.add(package.modules)
        rejected = self.modules.compile(build, [*support_modules(), *package.modules])
        if broken := sorted(set(rejected) & set(support_modules())):
            raise ValueError(f"Lean rejects the support library: {broken[0]}: {rejected[broken[0]]}")
        return (make(rebound.contract, rejected=rejected) if rejected else package), rebound

    def take_compiled(self, tool: Tool) -> None:
        """Offer this run the compiled models of the earlier one. Without them it has the same results, only later."""
        if (given := self.settings.previous_models) is None:
            return
        place = self.repository / given.path
        folder = place.parent if place.name == INDEX_NAME else place
        try:
            self.modules = CompiledModules(load_compiled(folder, given.sha256, tool))
        except (OSError, ValueError) as error:
            self.models_unusable = str(error)[:2000]

    def compiled_models(self) -> dict[str, Any]:
        """Keep a list of the compiled models for later jobs and runs, and say how many this one had to compile.

        The digest of the list is what those jobs check it against.
        """
        index = None
        if self.lean is not None:
            self.modules.save(self.tool_io, self.lean.tool)
            index = file_sha256(self.tool_io / INDEX_NAME)
        reused = len(self.modules.reused)
        return {"compiled": len(self.modules.places) - reused, "reused": reused,
                "previous_unusable": self.models_unusable, "index_sha256": index}

    def unlike_the_build(self, name: str, contract: ComponentContract, manifest: ModelManifest, program: Program,
                         profile: _Profile) -> dict[Key, str]:
        """The modeled functions for which the build has other code, unless a difference in the contract covers them."""
        rows = {program.by_key[row.key]: row for row in manifest.functions if row.modeled}
        found, paths = profile.comparison.functions(program, rows)
        listed = [row for row in contract.differences if row.difference_id in COVERING]
        unlisted: dict[Key, str] = {}
        affected: dict[str, list[dict[str, Any]]] = {path: [] for path in paths}
        for key, (path, text) in found.items():
            row = rows[key]
            # A path in a difference is one of the target, so code from elsewhere needs a difference for everything.
            source = () if profile.graph.rows[row.key].outside else (row.source_path,)
            covering = [item.difference_id for item in listed if item.affects((), source)]
            affected[path].append({"function_id": row.function_id, "covered_by": covering})
            if not covering:
                unlisted[key] = f"{text} The contract lists no compiler or build difference that covers it."
        names = {key[1] for key in found}
        self.components[name]["compared_with_build"] = [
            {"path": path, "same": file.same and not affected[path], "options": list(file.options),
             "reason": file.reason, "functions": sorted(affected[path], key=lambda row: row["function_id"]),
             "others": len(file.functions - names)}
            for path in paths for file in [profile.comparison.files[path]]]
        return unlisted

    def compare(self, contract: ComponentContract, manifest: ModelManifest,
                profile: _Profile) -> tuple[dict[str, Any] | None, tuple[FunctionRow, ...] | None]:
        """The items of this round, or None when the previous round cannot be used, and what happened to each function."""
        configured = next((row for row in self.settings.previous_rounds if row.contract_id == contract.contract_id), None)
        previous: RoundBundle | None = None
        functions: tuple[FunctionRow, ...] | None = None
        plan: tuple = ()
        if configured is not None:
            assert self.lean is not None
            try:
                previous = load_bundle(self.repository / configured.path, configured.sha256, self.opened)
                plan = tuple(plan_upkeep(previous, DecisionState(
                    contract, manifest, profile.graph, {}, self.lean.tool, NOT_A_DECISION, NOT_A_DECISION),
                    outside_digests(contract, manifest)).items)
                functions = function_rows(profile.since(previous.inventory), previous.manifest, manifest)
            except (OSError, ValueError) as error:
                self.gap(f"the previous round of component {contract.contract_id} cannot be used, so there is no "
                         f"record of what changed: {error}", contract.contract_id, GapCode.INPUT_UNAVAILABLE)
                return None, None
        items = round_items(contract, manifest, previous, plan)
        return items_document(contract, manifest, previous, items, functions), functions


def items_document(contract: ComponentContract, manifest: ModelManifest, previous: RoundBundle | None,
                   items: Sequence[RoundItem], functions: Sequence[FunctionRow] | None) -> dict[str, Any]:
    rows = [plain(row) for row in items]
    for row in rows:
        RoundItem.from_mapping(row, "item")
    earlier: DocumentRef | None = previous.ref if previous else None
    return {"schema": LEAN_MODEL_ROUND_ITEMS.schema, "contract": plain(contract.ref), "manifest": plain(manifest.ref),
            "previous_round": plain(earlier), "items": rows,
            "functions": None if functions is None else [plain(row) for row in functions]}


def _compiler(captured: Capture, native: NativeTools) -> Tool:
    known = captured.compilers
    name = COMPILER if COMPILER in known else min(known, default=COMPILER)
    version = known.get(name, "").strip().splitlines()
    return Tool(name, version[0][:200] if version else "unknown", native.image.sha256)


def _validate_input(context: JobContext, _result: Mapping[str, Any] | None) -> None:
    if not ModelGenerationSettings.from_mapping(context.config.settings).enabled:
        raise ValueError(f"{JOB_ID} is disabled")
    if {name: tuple(step.tasks) for name, step in context.config.steps.items()} != TOPOLOGY:
        raise ValueError(f"{JOB_ID} task configuration mismatch")


def contracts_identity(_target: Path | None, run_root: Path, repository_root: Path) -> str:
    """The contracts and library descriptions, so that a run does not keep models made from earlier ones."""
    jobs = configuration_snapshot(run_root).document["jobs"]
    settings = ModelGenerationSettings.from_mapping(jobs[JOB_ID]["settings"])
    return folder_identity(repository_root / settings.contracts_dir, repository_root / LIBRARIES_DIR)


def _generate(unit: UnitContext, native_factory: NativeFactory, lean_factory: LeanFactory,
              scope_loader: ScopeLoader) -> Mapping[str, Any]:
    settings = ModelGenerationSettings.from_mapping(unit.job.config.settings)
    repository = Path(unit.job.repository_root)
    identity = resolve_target_identity(Path(unit.job.run_root), repository_root=repository)
    names = target_names(identity, settings.target)
    commit = run_commit(identity)
    selection = select_contracts(repository / settings.contracts_dir, names, repository / LIBRARIES_DIR, commit)
    run = _Generation(unit, settings, identity, native_factory, lean_factory, scope_loader)
    for problem in selection.problems:
        run.gap(problem, code=GapCode.INPUT_UNAVAILABLE)
    choice = choose_contracts(selection.readable, commit) if selection.readable else None
    if choice is not None:
        run.publish_choice(choice)
    if selection.contracts:
        run.generate(selection.contracts)
        run.ask_for_a_retry()
    contract_targets = sorted({row.snapshot.target for row in selection.contracts} | {row for _, row in selection.others})
    no_contract = None
    if not selection.contracts and contract_targets:
        no_contract = (f"no usable contract is for target {' or '.join(names)}. The contracts in {settings.contracts_dir} are "
                       f"for {', '.join(contract_targets)}. If one of these is the same target, set `target` to it")
        if close := beginnings(names, contract_targets):
            run.gap(f"no usable contract is for target {' or '.join(names)}, but there are contracts for {' and '.join(close)}. "
                    f"If this is the same target, set `target = \"{close[-1]}\"` for this job",
                    code=GapCode.INPUT_UNAVAILABLE)
    status = (ProducerStatus.COMPLETED_WITH_GAPS if run.gaps else ProducerStatus.COMPLETED if run.components
              else ProducerStatus.NOT_APPLICABLE)
    result = {
        "terminal_status": status.value,
        "run_target_names": list(names),
        "contract_target_names": contract_targets,
        "no_contract": no_contract,
        "components": [run.components[key] for key in sorted(run.components)],
        "not_applicable": run.not_applicable,
        "contracts_for_other_targets": [{"contract_id": key, "target": target} for key, target in selection.others],
        "unused_previous_rounds": [row.contract_id for row in settings.previous_rounds
                                   if row.contract_id not in run.components],
        "unused_boundary_functions": [row.contract_id for row in settings.boundary_functions
                                      if row.contract_id not in run.components],
        "contract_choice": None if choice is None else choice.to_dict(),
        "new_functions_outside_components": run.new_functions,
        "left_out_sources": run.left_out_sources,
        "other_projects": run.other_projects,
        "object_facts": run.object_facts,
        "thread_facts": run.thread_facts,
        "compiled_models": run.compiled_models(),
        "gaps": run.gaps,
    }
    unit.job.write_json(LEAN_MODEL_GENERATION_TOOL_IO, "summary.json", result)
    return result


def _lost(_unit: UnitContext, _reason: str) -> Mapping[str, Any]:
    return {"run_target_names": [], "contract_target_names": [], "no_contract": None,
            "components": [], "not_applicable": [], "contracts_for_other_targets": [], "unused_previous_rounds": [],
            "unused_boundary_functions": [], "contract_choice": None, "new_functions_outside_components": {}, "left_out_sources": {},
            "other_projects": {},
            "object_facts": {}, "thread_facts": {}, "compiled_models": None}


def build_job(*, native_factory: NativeFactory = ContainerTools, lean_factory: LeanFactory = container_lean,
              scope_loader: ScopeLoader = accepted_cpp_scopes) -> Job:
    def handler(unit: UnitContext) -> Mapping[str, Any]:
        return _generate(unit, native_factory=native_factory, lean_factory=lean_factory, scope_loader=scope_loader)

    units = (Unit(UNIT_ID, wrap_non_halting_unit(UNIT_ID, handler, fallback_factory=_lost)),)
    return Job(
        JOB_ID, "lean_model_generation", UnitExecutor(units).execute, units=units,
        produces=PRODUCES, consumes=CONSUMES, target_access=TargetAccess.ACCEPTED_EVIDENCE,
        input_validators=(_validate_input,), schema_identity=LEAN_MODEL_ROUND_ITEMS.schema,
        external_input_identity=lean_code_identity(JOB_ID, contracts_identity),
    )
