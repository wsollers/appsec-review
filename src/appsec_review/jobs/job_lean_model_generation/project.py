"""What to model and from which code: the contracts, the source state, and the compiled project."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
from collections import defaultdict
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from appsec_review.container_runtime import ContainerExecutor
from appsec_review.jobs.cpp_index_scopes import (
    IndexScope,
    _catalog_for_tool,
    container_compile_database,
    partition_compile_commands,
    project_prefix,
)
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.identity import OutsideSource, SnapshotRef
from appsec_review.lean.extract.capture import Capture, CapturedUnit, CompileUnit, capture
from appsec_review.lean.extract.inventory import Origins
from appsec_review.lean.extract.regions import SourceRegions, source_regions
from appsec_review.lean.saved_capture import folder_sha256
from appsec_review.observability.findings.target_identity import ResolvedTargetIdentity

NATIVE_TOOL_ID = "tool-native-cpp"
TARGET = "/target"
MOUNTS = {"build": "/build", "sysroot": "/sysroot"}
CONTENT_ALGORITHM = "sha256-bounded-tree-v1"
OPTIMIZATION = re.compile(r"-O([0-3sgz]|fast)?")


@dataclass(frozen=True)
class Selection:
    """The contracts of this target. ``others`` lists contracts written for other targets."""

    contracts: tuple[ComponentContract, ...]
    others: tuple[tuple[str, str], ...]
    problems: tuple[str, ...]


def select_contracts(folder: Path, targets: Collection[str]) -> Selection:
    contracts: dict[str, ComponentContract] = {}
    others, problems = [], []
    for path in sorted(folder.glob("*.json")):
        try:
            contract = ComponentContract.from_mapping(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError) as error:
            problems.append(f"component contract {path.name} cannot be used: {error}")
            continue
        if contract.snapshot.target not in targets:
            others.append((contract.contract_id, contract.snapshot.target))
        elif contract.contract_id in contracts:
            problems.append(f"component contract {path.name} repeats the ID {contract.contract_id}")
        else:
            contracts[contract.contract_id] = contract
    return Selection(tuple(contracts[key] for key in sorted(contracts)), tuple(others), tuple(problems))


def folder_identity(folder: Path) -> str:
    """A digest of the contract files, to be compared between runs of the job."""
    rows = [(path.name, hashlib.sha256(path.read_bytes()).hexdigest()) for path in sorted(folder.glob("*.json"))]
    return hashlib.sha256(json.dumps(rows).encode()).hexdigest()


def target_names(identity: ResolvedTargetIdentity, configured: str | None) -> tuple[str, ...]:
    """The names a contract may use for this target."""
    if configured:
        return (configured,)
    return tuple(dict.fromkeys((identity.target_id, identity.target_id.rsplit("/", 1)[-1])))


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
        "git_sha": commit if commit and len(commit) in (40, 64) else None,
    })


def choose_scope(scopes: Sequence[IndexScope], contract: ComponentContract) -> IndexScope:
    """The C++ project that has the source files of a contract."""
    wanted = {row.source_path for row in contract.functions}
    found = {scope.scope_id: len(wanted & {str(row["target_path"]) for row in scope.files}) for scope in scopes}
    best = max(found.values(), default=0)
    fitting = [scope for scope in scopes if found[scope.scope_id] == best]
    if not best:
        raise ValueError(f"no accepted C++ project has a source file of component {contract.contract_id}")
    if len(fitting) > 1:
        raise ValueError(f"component {contract.contract_id} fits several C++ projects equally: "
                         + ", ".join(scope.scope_id for scope in fitting))
    return fitting[0]


@dataclass(frozen=True)
class Project:
    """A C++ project ready to compile. Every path below ``source_root`` is relative to the target."""

    source_root: Path
    recorded: Mapping[str, str]
    mounts: Mapping[Path, str]
    units: tuple[CompileUnit, ...]
    failed: tuple[CapturedUnit, ...]


def without_optimization(argv: Sequence[str]) -> tuple[str, ...]:
    """The same command without optimization. The compiler follows the last ``-O``, so the original stays visible."""
    level = next((item for item in reversed(argv) if OPTIMIZATION.fullmatch(item)), "-O0")
    return tuple(argv) if level == "-O0" else (*argv, "-O0")


def open_project(scope: IndexScope, folder: Path) -> Project:
    """Prepare the accepted files of ``scope``. ``folder`` is used only for a project below the target root.

    A unit that cannot be compiled once with one set of arguments is returned as failed, because
    the inventory must not describe the project as complete without it.
    """
    prefix = project_prefix(scope.root)
    source = scope.case_root / "source"
    if prefix:
        shutil.copytree(source, folder / "source" / prefix, symlinks=True)
        source = folder / "source"
    supported, unsupported = partition_compile_commands(scope.compile_commands)
    rows = container_compile_database(scope.root, supported, TARGET, case_root=scope.case_root)
    variants: dict[str, dict[tuple[str, tuple[str, ...]], None]] = defaultdict(dict)
    for row in rows:
        path = prefix + row["file"][len(TARGET) + 1:]
        variants[path][row["directory"], without_optimization(row["arguments"])] = None
    units, failed = [], []
    for path, commands in sorted(variants.items()):
        directory, argv = next(iter(commands))
        if len(commands) == 1:
            units.append(CompileUnit(path, directory, argv))
        else:
            failed.append(CapturedUnit(path, argv, directory, None, None,
                                       f"compiled {len(commands)} times with different arguments"))
    failed.extend(CapturedUnit(row.path, (), TARGET, None, None, f"not C or C++: {row.reason}")
                  for row in unsupported)
    mounts = {scope.case_root / name: target for name, target in MOUNTS.items() if (scope.case_root / name).is_dir()}
    return Project(source, {TARGET: f"{TARGET}/{prefix}".rstrip("/")}, mounts, tuple(units), tuple(failed))


class NativeTools(Protocol):
    """The compiler image. Tests replace it."""

    image: OutsideSource

    def capture(self, project: Project, work: Path) -> Capture: ...

    def regions(self, captured: Capture, work: Path) -> SourceRegions: ...


class ContainerTools:
    def __init__(self, repository_root: Path, run_root: Path) -> None:
        catalog = _catalog_for_tool(repository_root, NATIVE_TOOL_ID)
        tool: Any = catalog.tool(NATIVE_TOOL_ID)
        self.executor = ContainerExecutor(catalog, run_root)
        self.image = OutsideSource(tool.tag, self.executor.resolve_image(tool).removeprefix("sha256:"))

    def capture(self, project: Project, work: Path) -> Capture:
        return capture(self.executor, project.source_root, project.units, work,
                       recorded=project.recorded, mounts=project.mounts)

    def regions(self, captured: Capture, work: Path) -> SourceRegions:
        return source_regions(self.executor, captured, work)


def compile_project(tools: NativeTools, project: Project, work: Path) -> Capture:
    """Compile every unit. The result names each one that failed and why."""
    work.mkdir(parents=True, exist_ok=True)
    captured = (tools.capture(project, work) if project.units
                else Capture(project.source_root, {}, {}, {str(host): target for host, target in project.mounts.items()}))
    captured.units.update({unit.path: unit for unit in project.failed})
    return captured


def origins_of(project: Project, image: OutsideSource) -> Origins:
    """Where code outside the target came from: the build folder, the system root, or the image."""
    outside = {"/": image}
    for host, target in project.mounts.items():
        outside[target] = OutsideSource(f"the target's {host.name} folder", folder_sha256(host))
    return Origins(project.source_root, outside)
