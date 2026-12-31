"""What to model and from which code: the contracts, the source state, and the compiled project."""
from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import shutil
from collections import defaultdict
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import partial
from pathlib import Path
from typing import Any, Protocol

from appsec_review.config.windows_msvc import uses_windows_container
from appsec_review.container_runtime import ContainerExecutor, ExecutionRequest, Mount
from appsec_review.container_runtime.project_images import receipt_build_image
from appsec_review.jobs.compiler_options import OPTIMIZATION
from appsec_review.jobs.cpp_index_scopes import (
    IndexScope,
    _catalog_for_tool,
    container_compile_database,
    partition_compile_commands,
    project_prefix,
)
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.describing import expand, load_libraries
from appsec_review.lean.determination.identity import OutsideSource, SnapshotRef, source_of_unit, version_unit
from appsec_review.lean.determination.inventory import FileVersion
from appsec_review.lean.determination.model import LinkedLibrary
from appsec_review.lean.determination.searching import WantedNames
from appsec_review.lean.extract.build_difference import BuildCommand, Invocation, front_end
from appsec_review.lean.extract.build_image import BuildImageError, build_image_request
from appsec_review.lean.extract.capture import (
    PRECOMPILED,
    Capture,
    CapturedUnit,
    CaptureError,
    CompileUnit,
    base_arguments,
    capture,
    native_request,
)
from appsec_review.lean.extract.inventory import Origins, Program, code_arguments
from appsec_review.lean.extract.linked import Ask, library_imports, linked_libraries
from appsec_review.lean.extract.names_used import BuiltFile, LibraryImports
from appsec_review.lean.extract.regions import SourceRegions, source_regions
from appsec_review.lean.extract.versions import same_code
from appsec_review.lean.left_files import read_left_file
from appsec_review.lean.saved_capture import folder_sha256
from appsec_review.observability.findings.target_identity import ResolvedTargetIdentity

from .built import Outputs, outputs_of
from .generated import build_text

NATIVE_TOOL_ID = "tool-native-cpp"
TARGET = "/target"
SYSROOT = "/sysroot"
MOUNTS = {"build": "/build", "sysroot": SYSROOT}
IN_BUILD = re.compile(r"((?:--sysroot=|(?:-isystem|-iquote|-idirafter|-include|-imacros|-I)=?)?)/build(/.*)?", re.S)
CONTENT_ALGORITHM = "sha256-bounded-tree-v1"
IN_IMAGE = Path(__file__).with_name("in_image")
SHOWN_OPTIONS = 8


@dataclass(frozen=True)
class Selection:
    """The contracts of this target, ready to use. ``others`` lists contracts written for other targets.

    ``readable`` has them as they were written, together with those that cannot be used.
    """

    contracts: tuple[ComponentContract, ...]
    readable: tuple[ComponentContract, ...]
    others: tuple[tuple[str, str], ...]
    problems: tuple[str, ...]


def select_contracts(folder: Path, targets: Collection[str], libraries_folder: Path, commit: str | None) -> Selection:
    """The contracts of this target, with the shared descriptions of the libraries that each one names."""
    libraries, unusable = load_libraries(libraries_folder)
    found: dict[str, list[tuple[str, ComponentContract]]] = defaultdict(list)
    usable, readable, others, problems = [], [], [], [*unusable]
    for path in sorted(folder.glob("*.json")):
        try:
            contract = ComponentContract.from_mapping(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError) as error:
            problems.append(f"component contract {path.name} cannot be used: {error}")
            continue
        if contract.snapshot.target in targets:
            found[contract.contract_id].append((path.name, contract))
        else:
            others.append((contract.contract_id, contract.snapshot.target))
    for name, rows in sorted(found.items()):
        if len(rows) > 1:
            files = ", ".join(file for file, _ in rows)
            rows = [row for row in rows if commit is not None and row[1].snapshot.git_sha == commit]
            used = f"only {rows[0][0]} is used, which is for the commit of this run" if len(rows) == 1 else "none is used"
            problems.append(f"component contracts {files} have the same ID {name}, so {used}")
            if len(rows) != 1:
                continue
        [(file, contract)] = rows
        readable.append(contract)
        try:
            usable.append(expand(contract, libraries))
        except ValueError as error:
            problems.append(f"component contract {file} cannot be used: {error}")
    return Selection(tuple(usable), tuple(readable), tuple(others), tuple(problems))


def folder_identity(*folders: Path) -> str:
    """A digest of the JSON files in these folders, to be compared between runs of the job."""
    rows = [(path.name, hashlib.sha256(path.read_bytes()).hexdigest())
            for folder in folders for path in sorted(folder.glob("*.json"))]
    return hashlib.sha256(json.dumps(rows).encode()).hexdigest()


def target_names(identity: ResolvedTargetIdentity, configured: str | None) -> tuple[str, ...]:
    """The names a contract may use for this target."""
    if configured:
        return (configured,)
    return tuple(dict.fromkeys((identity.target_id, identity.target_id.rsplit("/", 1)[-1])))


def beginnings(targets: Collection[str], others: Collection[str]) -> list[str]:
    """The names in ``others`` that a target name begins with, such as ``ddnet`` for ``ddnet-20.2.1``."""
    return sorted({name for name in others for target in targets if target.casefold().startswith(name.casefold())})


def run_commit(identity: ResolvedTargetIdentity) -> str | None:
    """The commit of the run if it is recorded in full."""
    commit = identity.snapshot_commit
    return commit if commit and len(commit) in (40, 64) else None


def snapshot_of(target: str, identity: ResolvedTargetIdentity) -> SnapshotRef:
    """The source state of this run. The content digest tells a changed checkout from its commit."""
    commit, content = identity.snapshot_commit, identity.source_fingerprint
    label = commit or content
    if label is None:
        raise ValueError("the run records neither a commit nor a content digest of the target")
    return SnapshotRef.from_mapping({
        "target": target,
        "snapshot_id": label,
        "content_algorithm": CONTENT_ALGORITHM if content else None,
        "content_sha256": content,
        "git_sha": run_commit(identity),
    })


def _files(scope: IndexScope) -> set[str]:
    return {str(row["target_path"]) for row in scope.files}


def files_all_missing(scopes: Sequence[IndexScope], contract: ComponentContract) -> tuple[str, ...]:
    """The source files of a contract if the snapshot has none of them, otherwise nothing.

    A project lists every file below its root, compiled or not. So only a project whose root is above a file
    can show that the file is missing.
    """
    wanted = {row.source_path for row in contract.functions}
    there = set().union(*map(_files, scopes))
    missing = all(path not in there and any(path.startswith(project_prefix(scope.root)) for scope in scopes)
                  for path in wanted)
    return tuple(sorted(wanted)) if missing else ()


def choose_scope(scopes: Sequence[IndexScope], contract: ComponentContract) -> IndexScope:
    """The C++ project that has the source files of a contract. Of several, the one that contains the others."""
    wanted = {row.source_path for row in contract.functions}
    found = {scope.scope_id: len(wanted & _files(scope)) for scope in scopes}
    best = max(found.values(), default=0)
    fitting = [scope for scope in scopes if found[scope.scope_id] == best]
    if not best:
        raise ValueError(f"no accepted C++ project has a source file of component {contract.contract_id}")
    outermost = [scope for scope in fitting
                 if all(project_prefix(other.root).startswith(project_prefix(scope.root)) for other in fitting)]
    if len(outermost) != 1:
        raise ValueError(f"component {contract.contract_id} fits several C++ projects equally, and none of them contains "
                         f"the others: {', '.join(f'{scope.scope_id} in {scope.root}' for scope in fitting)}")
    return outermost[0]


@dataclass(frozen=True)
class Project:
    """A C++ project ready to compile. Every path below ``source_root`` is relative to the target.

    ``repeats`` has the further commands of files that the build compiles more than once. ``commands`` has
    all commands of each file with what the build's own command has besides. ``image`` is the image that the build
    receipt names, and ``outputs`` are the files that the build left. ``generated`` are the text files that the build
    wrote. They stand where the build wrote them and count as files of the target. ``headers_only`` has the files
    that are compiled and not among the units because they add no code, with the reason.
    """

    source_root: Path
    recorded: Mapping[str, str]
    mounts: Mapping[Path, str]
    units: tuple[CompileUnit, ...]
    failed: tuple[CapturedUnit, ...]
    repeats: Mapping[str, tuple[CompileUnit, ...]] = field(default_factory=dict)
    commands: Mapping[str, tuple[BuildCommand, ...]] = field(default_factory=dict)
    image: Mapping[str, Any] | None = None
    outputs: Outputs = field(default_factory=Outputs)
    generated: tuple[str, ...] = ()
    headers_only: Mapping[str, str] = field(default_factory=dict)


def optimization(argv: Sequence[str]) -> str:
    """The optimization level of a command. The compiler follows the last ``-O``."""
    return next((item for item in reversed(argv) if OPTIMIZATION.fullmatch(item)), "-O0")


def without_optimization(argv: Sequence[str]) -> tuple[str, ...]:
    """The same command without optimization. The original level stays visible."""
    return tuple(argv) if optimization(argv) == "-O0" else (*argv, "-O0")


def command_key(unit: CompileUnit, recorded: Mapping[str, str]) -> tuple[str, tuple[str, ...]]:
    """The part of a command that its code can depend on, which is not the name of its object file."""
    try:
        return unit.directory, base_arguments(unit, recorded)
    except CaptureError:
        return unit.directory, (*unit.argv, *unit.removed)


def distinct_commands(units: Collection[CompileUnit], recorded: Mapping[str, str]) -> tuple[CompileUnit, ...]:
    """The commands of one file that may give different code, in an order that does not depend on the build's.

    Each has the object files of all commands that are the same. The one whose object file comes first by name is the
    first, so adding a program normally leaves the others as they are.
    """
    found: dict[tuple[str, tuple[str, ...]], CompileUnit] = {}
    outputs: dict[tuple[str, tuple[str, ...]], set[str]] = defaultdict(set)
    for unit in sorted(units, key=lambda unit: (unit.directory, unit.argv, unit.removed)):
        key = command_key(unit, recorded)
        found.setdefault(key, unit)
        outputs[key].update(unit.outputs)
    merged = [replace(unit, outputs=tuple(sorted(outputs[key]))) for key, unit in found.items()]
    return tuple(sorted(merged, key=lambda unit: (unit.outputs, unit.directory, unit.argv, unit.removed)))


def copy_writable(source: Path, destination: Path) -> None:
    """Copy a folder of accepted files, which are read-only, so that others can be added to it."""
    shutil.copytree(source, destination, symlinks=True, copy_function=shutil.copyfile)
    for folder, _, _ in os.walk(destination):
        os.chmod(folder, 0o755)


def in_target(value: str, place: str) -> str:
    """A path in the build folder, or an option with one, as it is with that folder at ``place`` in the project."""
    found = IN_BUILD.fullmatch(value)
    return found[1] + posixpath.normpath(f"{TARGET}/{place}{found[2] or ''}") if found else value


def open_project(scope: IndexScope, folder: Path) -> Project:
    """Prepare the accepted files of ``scope``. A copy of them goes to ``folder``, with the files that the build wrote.

    Generated files count as code of the target, because they are part of its programs. Without a mapping the scope
    does not say where they were. They are then mounted beside the target and do not count.

    A file that is not C or C++ is returned as failed, because the inventory must not describe the
    project as complete without it. The same holds for a generated file that cannot be compiled. Each unit keeps the
    options that the C++ job removed from its command, so that :func:`base_arguments` can refuse it.
    """
    prefix = project_prefix(scope.root)
    source, written = scope.case_root / "source", build_text(scope)
    place = written.place if written else None
    if prefix or place:
        copy_writable(source, folder / "source" / prefix)
        source = folder / "source"
    if written and place:
        scope = replace(scope, compile_commands=(*scope.compile_commands, *written.commands))
        for inner, _, _ in os.walk(scope.case_root / "build"):  # A command can run in a folder without text files.
            (source / prefix / place / os.path.relpath(inner, scope.case_root / "build")).mkdir(parents=True, exist_ok=True)
        for path, file in written.files.items():
            (source / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(file, source / path)
    supported, unsupported = partition_compile_commands(scope.compile_commands)
    rows = container_compile_database(scope.root, supported, TARGET, case_root=scope.case_root)
    if place:
        rows = [{"file": row["file"], "directory": in_target(row["directory"], place),
                 "arguments": [in_target(value, place) for value in row["arguments"]]} for row in rows]
    recorded = {TARGET: f"{TARGET}/{prefix}".rstrip("/")}
    commands: dict[str, list[CompileUnit]] = defaultdict(list)
    built: dict[str, set[BuildCommand]] = defaultdict(set)
    for command, row in zip(supported, rows, strict=True):
        path = prefix + row["file"][len(TARGET) + 1:]
        unit = CompileUnit(path, row["directory"], without_optimization(row["arguments"]),
                           (*command.get("dropped_options", ()),
                            *(option for option in command.get("left_out_options", ()) if PRECOMPILED in option)))
        level = optimization(row["arguments"])
        made = command.get("output_path")
        commands[path].append(replace(unit, outputs=(str(made),)) if made else unit)
        built[path].add(BuildCommand(unit, (*command.get("left_out_options", ()), *[level] * (level != "-O0")),
                                     command.get("build_compiler")))
    units = {path: distinct_commands(found, recorded) for path, found in sorted(commands.items())}
    unread = {**{row.path: f"not C or C++: {row.reason}" for row in unsupported}, **(written.unread if written else {})}
    failed = tuple(CapturedUnit(path, (), TARGET, None, None, reason) for path, reason in unread.items())
    mounts = {scope.case_root / name: target for name, target in MOUNTS.items()
              if (scope.case_root / name).is_dir() and not (place and name == "build")}
    receipt = scope.build_receipt or {}
    return Project(source, recorded, mounts, tuple(found[0] for found in units.values()), failed,
                   {path: found[1:] for path, found in units.items() if len(found) > 1},
                   {path: tuple(sorted(found, key=repr)) for path, found in sorted(built.items())},
                   None if uses_windows_container(receipt) else receipt_build_image(receipt), outputs_of(scope),
                   tuple(sorted(written.files)) if written else (), written.headers_only if written else {})


class NativeTools(Protocol):
    """The compiler image. Tests replace it."""

    image: OutsideSource

    def capture(self, project: Project, work: Path) -> Capture: ...

    def regions(self, captured: Capture, work: Path) -> SourceRegions: ...

    def libraries(self, project: Project, program: Program, work: Path) -> tuple[LinkedLibrary, ...]:
        """The library files that have the functions this project calls and doesn't define."""
        ...

    def imports(self, project: Project, program: Program, names: WantedNames, work: Path,
                sonames: Collection[str] = ()) -> LibraryImports | str:
        """What the libraries of the build import of these names, or why that isn't known."""
        ...

    def front_end(self, project: Project, commands: Sequence[Invocation], work: Path) -> Sequence[str | CaptureError]:
        """The IR of each command for the comparison with the build, or why there is none."""
        ...

    def configure(self, source_root: Path, root: str, case: Path) -> Mapping[str, Any]:
        """Configure the CMake project in folder ``root`` without building it. ``case`` gets its ``build`` folder.

        Returns what ``in_image/configure.py`` writes.
        """
        ...

    def in_image(self, tool_id: str) -> NativeTools:
        """The same tools in another image, which has to be built on this one."""
        ...


class _SameToolsElsewhere(ContainerExecutor):
    """Runs the requests that name the compiler image in an image that is built on it."""

    def __init__(self, catalog: Any, run_root: Path, tool_id: str) -> None:
        super().__init__(catalog, run_root)
        self.tool_id = tool_id

    def execute(self, request: ExecutionRequest) -> Any:
        return super().execute(replace(request, tool_id=self.tool_id))


class ContainerTools:
    def __init__(self, repository_root: Path, run_root: Path, tool_id: str = NATIVE_TOOL_ID) -> None:
        catalog = _catalog_for_tool(repository_root, tool_id)
        tool: Any = catalog.tool(tool_id)
        self.roots = repository_root, run_root
        self.executor = _SameToolsElsewhere(catalog, run_root, tool_id)
        self.image = OutsideSource(tool.tag, self.executor.resolve_image(tool).removeprefix("sha256:"))

    def capture(self, project: Project, work: Path) -> Capture:
        return capture(self.executor, project.source_root, project.units, work,
                       recorded=project.recorded, mounts=project.mounts)

    def regions(self, captured: Capture, work: Path) -> SourceRegions:
        return source_regions(self.executor, captured, work)

    def libraries(self, project: Project, program: Program, work: Path) -> tuple[LinkedLibrary, ...]:
        return linked_libraries(library_image(project, self.executor), program, work)

    def imports(self, project: Project, program: Program, names: WantedNames, work: Path,
                sonames: Collection[str] = ()) -> LibraryImports | str:
        try:
            return library_imports(library_image(project, self.executor), program, names, work, sonames)
        except BuildImageError as error:
            return str(error)

    def front_end(self, project: Project, commands: Sequence[Invocation], work: Path) -> Sequence[str | CaptureError]:
        try:
            return front_end(self.executor, project.source_root, commands, work, project.recorded, project.mounts)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def configure(self, source_root: Path, root: str, case: Path) -> Mapping[str, Any]:
        done = self.executor.execute(ExecutionRequest(
            tool_id=NATIVE_TOOL_ID, argv=("/usr/bin/python3", "/in_image/configure.py", f"{TARGET}/{project_prefix(root)}"),
            target_root=source_root.resolve(), scratch_root=case, extra_mounts=(Mount(IN_IMAGE, "/in_image", True),),
            working_directory="/scratch"))
        result = case / "result.json"
        if not os.path.lexists(result):
            raise CaptureError(f"it could not be configured: {done.terminal_status} (exit {done.exit_code})")
        return json.loads(read_left_file(result))

    def in_image(self, tool_id: str) -> NativeTools:
        return ContainerTools(*self.roots, tool_id)


def same_version(first: CapturedUnit, other: CapturedUnit) -> bool:
    """Whether two commands for one file give the same code. Debug information can number the same things differently."""
    def options(unit: CapturedUnit) -> tuple[object, ...]:
        return unit.argv[0], code_arguments(unit.argv, source_of_unit(unit.path))

    return options(first) == options(other) and (
        first.ir_sha256 == other.ir_sha256 or same_code(first.text(), other.text()))


def without_code(first: CapturedUnit, other: CapturedUnit) -> CapturedUnit:
    """A failed unit for a file whose ``other`` command fails or gives other code."""
    if other.error:
        reason = f"compiled more than once, and one of the commands fails: {other.error}"
    else:
        options = sorted({*first.argv} ^ {*other.argv})
        shown = [*options[:SHOWN_OPTIONS], *["..."] * (len(options) > SHOWN_OPTIONS),
                 *["the folder they run in"] * (first.cwd != other.cwd)]
        reason = ("compiled more than once with different results; the commands differ in "
                  + (", ".join(shown) or "the order of their options"))
    return replace(first, ir_sha256=None, ir_path=None, error=reason)


@dataclass(frozen=True)
class Compiled:
    """The compiled project. ``commands`` has the build's commands of each unit, and ``objects`` the object files that
    they made. A source file has more than one unit if the build makes different code of it."""

    captured: Capture
    commands: Mapping[str, tuple[BuildCommand, ...]]
    objects: Mapping[str, tuple[str, ...]]

    def programs(self, outputs: Outputs) -> dict[str, tuple[str, ...]]:
        """The programs that each unit can be part of."""
        return {unit: tuple(sorted(programs_with(made, outputs))) for unit, made in self.objects.items()}

    def versions(self, outputs: Outputs) -> tuple[FileVersion, ...]:
        """The units of each source file that has several."""
        several = {source_of_unit(unit) for unit in self.objects if unit != source_of_unit(unit)}
        programs = self.programs(outputs)
        return tuple(FileVersion(unit, source_of_unit(unit), self.objects[unit], programs[unit])
                     for unit in sorted(self.objects) if source_of_unit(unit) in several)


def programs_with(objects: Iterable[str], outputs: Outputs) -> dict[str, bool]:
    """The programs that can have one of ``objects``, and whether they certainly do."""
    found: dict[str, bool] = {}
    for name in objects:
        for program, certain in outputs.containing.get(name, {}).items():
            found[program] = certain or found.get(program, False)
    return found


def _identity(command: CompileUnit, others: Collection[CompileUnit]) -> str:
    """What tells the version made by ``command`` apart. Its object files keep their names when an option changes."""
    known = command.outputs and all(set(command.outputs).isdisjoint(other.outputs) for other in others if other != command)
    rest = () if known else (command.directory, *command.argv, "", *command.removed)
    return hashlib.sha256("\0".join((*command.outputs, "", *rest)).encode()).hexdigest()


def compile_versions(tools: NativeTools, project: Project, work: Path, keep: bool = True) -> Compiled:
    """Compile every distinct command of the build. The result names each file that failed and why.

    A file that the build compiles more than once is one unit if every command gives the same code. Otherwise each
    version is a unit of its own, see ``version_unit``. With ``keep`` false such a file counts as not compiled.
    """
    work.mkdir(parents=True, exist_ok=True)
    captured = (tools.capture(project, work) if project.units
                else Capture(project.source_root, {}, {}, {str(host): target for host, target in project.mounts.items()}))
    units = captured.units
    commands = {unit.path: (unit, *project.repeats.get(unit.path, ())) for unit in project.units}
    versions = {path: {path: [rows[0]]} for path, rows in commands.items()}
    for number in range(max(map(len, project.repeats.values()), default=0)):
        layer = {path: found[number] for path, found in project.repeats.items() if len(found) > number}
        folder = work / f"again-{number}"
        for path, other in tools.capture(replace(project, units=tuple(layer.values())), folder).units.items():
            if units[path].error:
                continue
            command, known = layer[path], versions[path]
            if not other.error:
                if same := next((unit for unit in known if same_version(units[unit], other)), None):
                    known[same].append(command)
                    continue
                if keep:
                    unit = version_unit(path, _identity(command, commands[path]))
                    if unit in units or other.ir_path is None:
                        raise ValueError(f"the versions of {path} cannot be told apart")
                    moved = other.ir_path.rename(work / f"version-{number}-{other.ir_path.name}")
                    units[unit], known[unit] = replace(other, path=unit, ir_path=moved), [command]
                    continue
            failed = without_code(units[path], other)
            left = [units[path], *(units.pop(unit) for unit in known if unit != path)]
            units[path] = failed
            for unit in left:
                if unit.ir_path is not None:
                    unit.ir_path.unlink()
        shutil.rmtree(folder)
    versions.update({path: {path: list(rows)} for path, rows in commands.items() if units[path].error})
    units.update({unit.path: unit for unit in project.failed})
    made = {unit: rows for found in versions.values() for unit, rows in found.items()}
    unit_of = {(source_of_unit(unit), command_key(row, project.recorded)): unit for unit, rows in made.items() for row in rows}
    objects = {unit: tuple(sorted({name for row in rows for name in row.outputs})) for unit, rows in made.items()}
    captured.programs = {unit: found for unit, rows in objects.items() if (found := programs_with(rows, project.outputs))}
    built: dict[str, list[BuildCommand]] = defaultdict(list)
    for path, rows in project.commands.items():
        for row in rows:
            built[unit_of.get((path, command_key(row.unit, project.recorded)), path)].append(row)
    return Compiled(captured, {unit: tuple(rows) for unit, rows in built.items()}, objects)


def compile_project(tools: NativeTools, project: Project, work: Path) -> Capture:
    """Compile every unit, for a use in which a source line has to have one meaning."""
    return compile_versions(tools, project, work, keep=False).captured


def library_image(project: Project, executor: ContainerExecutor) -> Ask:
    """Asks the image whose libraries the programs of this project link: the one it was built in, if that is known.

    A project with a system root was built in another image than the tool image, and only the headers of that one
    are here.
    """
    if project.image is not None:
        return partial(build_image_request, project.image)
    if SYSROOT in project.mounts.values():
        raise BuildImageError("the build has its own system root, and its receipt doesn't name the image it ran in")
    return partial(native_request, executor, project.source_root)


def linked_from(project: Project, tool_image: OutsideSource) -> OutsideSource | None:
    """The image that ``library_image`` asks, or None if nobody recorded it."""
    if project.image is not None:
        return OutsideSource("the project's build image", str(project.image["image_id"]).removeprefix("sha256:"))
    return None if SYSROOT in project.mounts.values() else tool_image


def library_record(project: Project, tool_image: OutsideSource, libraries: Collection[LinkedLibrary],
                   imports: LibraryImports | str | None,
                   built: Mapping[str, tuple[BuiltFile, ...]] | None = None) -> dict[str, Any]:
    """From which image, library files and finished programs the answers about the libraries come."""
    built_in = project.image
    return {
        "image": ({"tag": built_in["image_tag"], "image_id": built_in["image_id"], "role": "build image"} if built_in
                  else {"tag": tool_image.name, "image_id": f"sha256:{tool_image.sha256}", "role": "tool image"}),
        "linked_libraries": [plain(row) for row in libraries],
        "programs": {path: [{"file": file.file, "sha256": file.sha256, "needs": list(file.needs),
                             "defines": sorted(file.defines), "missing": list(file.missing)} for file in files]
                     for path, files in sorted((built or {}).items())},
        "searched_files": {path: {"sha256": file.sha256, "missing": list(file.missing), "defines": sorted(file.defines)}
                           for path, file in sorted(imports.files.items())}
        if isinstance(imports, LibraryImports) else {},
        "not_searched": imports if isinstance(imports, str) else None,
    }


def origins_of(project: Project, image: OutsideSource) -> Origins:
    """Where code outside the target came from: the build folder, the system root, or the image."""
    outside = {"/": image}
    for host, target in project.mounts.items():
        outside[target] = OutsideSource(f"the target's {host.name} folder", folder_sha256(host))
    return Origins(project.source_root, outside)
