"""Collect the evidence for each program: published compiler IR, the IR nobody published, and source facts."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import shutil
from typing import Any

from appsec_review.container_runtime import ContainerExecutor, ExecutionRequest, load_catalog
from appsec_review.jobs.cpp_index_scopes import IndexScope, execute_scope_tool, partition_compile_commands
from appsec_review.jobs.job_cpp_compiled_analysis.job import _NativeCppExecutor
from appsec_review.memory_introspection import source_scan
from appsec_review.storage import run_artifact, tool_input_json
from appsec_review.storage.shared import PublicationThreadPoolExecutor as ThreadPoolExecutor

from .settings import MemoryIntrospectionSettings

NATIVE_TOOL, SCAN_TOOL = "tool-native-cpp", "tool-tree-sitter"
PUBLISHED, EMITTED = "published", "emitted"
SCAN_REQUEST_SCHEMA = "appsec-review/memory-source-request/1"
_DIAGNOSTIC = re.compile(r"(?:fatal )?error: .*")

ExecutorFactory = Callable[[Any], Any]


@dataclass(frozen=True, slots=True)
class CompiledUnit:
    """One compile command and the compiler IR made from it."""

    unit: str
    source: str
    path: str  # relative to the run
    route: str
    compile_unit_id: str


@dataclass(frozen=True, slots=True)
class _Command:
    """An accepted compile command and the same command for the read-only container mounts."""

    accepted: Mapping[str, Any]
    mounted: Mapping[str, Any]

    @property
    def source(self) -> str:
        return str(self.accepted["target_path"])


def published_ir(run_root: Path, scope: IndexScope) -> list[CompiledUnit]:
    """The IR the compiled-analysis job kept. It covers a selection of the program, not all of it."""
    folder = scope.case_root / "analysis" / "ir"
    replayed = next((path for path in (scope.case_root / "replay-ir.json", scope.case_root / "normalized-compile-commands.json")
                     if path.is_file()), None)
    if replayed is None or not (folder / "receipt.json").is_file():
        return []
    rows = json.loads(replayed.read_text(encoding="utf-8"))
    units = []
    for item in json.loads((folder / "receipt.json").read_text(encoding="utf-8")):
        row = rows[item["index"]]
        output = scope.case_root / item["output"]
        if item["exit_code"] == 0 and not item.get("output_truncated") and row["file"] == item["source"] and output.is_file():
            units.append(CompiledUnit(f"{PUBLISHED}/{output.stem}", str(row["target_path"]),
                                      output.relative_to(run_root.resolve()).as_posix(), PUBLISHED, str(row["compile_unit_id"])))
    return units


def missing_commands(scope: IndexScope, published: Iterable[CompiledUnit]) -> list[_Command]:
    """Compile commands of the accepted build that no published IR comes from."""
    done = {unit.compile_unit_id for unit in published}
    accepted, _ = partition_compile_commands(scope.compile_commands)
    # The rewritten rows name a generic compiler. Keep the one the compiled analysis chose: the image has only that.
    return [_Command(command, {**mounted, "arguments": [command["arguments"][0], *mounted["arguments"][1:]]})
            for command, mounted in zip(accepted, scope.container_compile_database(), strict=True)
            if str(command["compile_unit_id"]) not in done]


def _native_executor(unit: Any) -> _NativeCppExecutor:
    return _NativeCppExecutor(load_catalog(unit.job.repository_root), unit.job.run_root, repository_root=unit.job.repository_root)


def emit_ir(unit: Any, scope: IndexScope, commands: Sequence[_Command], folder: Path, settings: MemoryIntrospectionSettings,
            executor_factory: ExecutorFactory | None = None) -> tuple[list[CompiledUnit], list[dict[str, str]], list[dict[str, Any]]]:
    """(units, commands that failed with their reason, container executions)"""
    size = settings.compile_batch_units
    batches = [commands[start:start + size] for start in range(0, len(commands), size)]

    def run(numbered: tuple[int, Sequence[_Command]]) -> tuple[list[CompiledUnit], list[dict[str, str]], dict[str, Any]]:
        number, batch = numbered
        scratch = folder / f"batch-{number:02d}"
        rows = [dict(command.mounted) for command in batch]
        execution = execute_scope_tool(unit, scope, NATIVE_TOOL, ("/opt/appsec/native.py", "ir"), scratch,
                                       executor_factory or _native_executor, compile_rows=rows, documents={"replay-ir.json": rows})
        receipt = scratch / "analysis" / "ir" / "receipt.json"
        results = {item["index"]: item for item in json.loads(receipt.read_text(encoding="utf-8"))} if receipt.is_file() else {}
        units, failed = [], []
        for index, command in enumerate(batch):
            output = scratch / "analysis" / "ir" / f"tu-{index:04d}.ll"
            reason = _failure(results.get(index), execution, output)
            if reason:
                failed.append({"source": command.source, "reason": reason})
            else:
                units.append(CompiledUnit(f"{EMITTED}/batch-{number:02d}/{output.stem}", command.source,
                                          output.relative_to(unit.job.run_root).as_posix(), EMITTED,
                                          str(command.accepted["compile_unit_id"])))
        return units, failed, execution

    with ThreadPoolExecutor(max_workers=settings.compile_workers) as pool:
        done = list(pool.map(run, enumerate(batches)))
    return ([item for units, _, _ in done for item in units], [item for _, failed, _ in done for item in failed],
            [execution for _, _, execution in done])


def _failure(result: Mapping[str, Any] | None, execution: Mapping[str, Any], output: Path) -> str:
    if result is None:
        cause = "ran out of time" if execution["timed_out"] else "ran out of memory" if execution["oom_killed"] \
            else f"stopped with exit code {execution['exit_code']}"
        return f"the compiler container {cause} and left no result for this file"
    if result.get("timeout"):
        return "the compiler took longer than its time limit"
    if result["exit_code"] != 0:
        found = _DIAGNOSTIC.search(result.get("stderr", ""))
        return f"the compiler rejected it: {found.group(0)[:200] if found else 'exit code ' + str(result['exit_code'])}"
    return "" if output.is_file() else "the compiler wrote no output"


def scan_sources(unit: Any, files: Sequence[Mapping[str, Any]], scratch: Path, settings: MemoryIntrospectionSettings,
                 executor_factory: ExecutorFactory | None = None) -> dict[str, Any]:
    """Read every accepted C and C++ file as text. ``gap`` says why there is no result."""
    if unit.job.target_root is None:
        return {"facts": None, "execution": None, "gap": "the target checkout is not available to this job"}
    if scratch.exists():
        shutil.rmtree(scratch)
    scratch.mkdir(parents=True)
    script = scratch / "source_scan.py"
    shutil.copyfile(Path(source_scan.__file__), script)
    script.chmod(0o644)
    tool_input_json(scratch / "request.json", {
        "schema": SCAN_REQUEST_SCHEMA, "root": "/target", "paths": [str(row["path"]) for row in files],
        "workers": settings.scan_workers, "seconds_per_file": settings.scan_seconds_per_file,
        "max_file_bytes": settings.scan_max_file_bytes, "worker_memory_bytes": settings.scan_worker_memory_bytes})
    executor = executor_factory(unit) if executor_factory else ContainerExecutor(
        load_catalog(unit.job.repository_root), unit.job.run_root)
    result = executor.execute(ExecutionRequest(
        SCAN_TOOL, ("/usr/local/bin/python", "/scratch/source_scan.py", "/scratch/request.json", "/scratch/facts.jsonl"),
        unit.job.target_root, scratch, working_directory="/scratch"))
    facts, execution = scratch / "facts.jsonl", asdict(result)
    if result.exit_code != 0 or result.timed_out or result.oom_killed or not facts.is_file():
        cause = "ran out of time" if result.timed_out else "ran out of memory" if result.oom_killed \
            else f"stopped with exit code {result.exit_code}"
        return {"facts": None, "execution": execution, "gap": f"the source reader {cause}"}
    return {"facts": run_artifact(unit.job.run_root, facts), "execution": execution, "gap": None}


def read_facts(path: Path, files: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The scanned rows, checked against the accepted catalogue: one per file, over the same bytes."""
    accepted = {str(row["path"]): str(row["sha256"]) for row in files}
    with path.open(encoding="utf-8") as stream:
        rows = [json.loads(line) for line in stream]
    if sorted(row["path"] for row in rows) != sorted(accepted):
        raise ValueError("the source reader did not answer for exactly the accepted files")
    changed = sorted(row["path"] for row in rows if row.get("sha256", accepted[row["path"]]) != accepted[row["path"]])
    if changed:
        raise ValueError(f"source changed after the catalogue accepted it: {', '.join(changed[:5])}")
    return rows
