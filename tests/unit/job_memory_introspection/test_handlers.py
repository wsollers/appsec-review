"""The job end to end over canned evidence: what it compiles, what it publishes and what it reports as missing."""

from __future__ import annotations

from collections.abc import Callable
import json
from pathlib import Path
import shutil
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.container_runtime.executor import ExecutionResult
from appsec_review.jobs.cpp_index_scopes import IndexScope
from appsec_review.jobs.job_memory_introspection import job as job_module
from appsec_review.jobs.job_memory_introspection.job import JOB_ID, PRODUCES, build_job
from appsec_review.runtime import JobContext, UnitContext
from appsec_review.observability.events import EventLog
from appsec_review.storage import file_sha256

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURES = REPO_ROOT / "tests" / "fixtures" / "memory_introspection"
FACTS = [json.loads(line) for line in (FIXTURES / "source-facts.jsonl").read_text(encoding="utf-8").splitlines()]
SCOPE = "cpp-scope-game"
Edit = Callable[[dict[str, Any]], None]


class Containers:
    """Answers for the compiler and the source reader from checked-in evidence, and keeps what they were asked."""

    def __init__(self, run_root: Path, *, rejects: frozenset[str] = frozenset(), scan_exit: int = 0, edit: Edit | None = None):
        self.run_root, self.rejects, self.scan_exit, self.edit = run_root, rejects, scan_exit, edit
        self.compiled: list[dict[str, Any]] = []

    def __call__(self, _unit: UnitContext) -> Containers:
        return self

    def execute(self, request: Any) -> ExecutionResult:
        scratch = request.scratch_root
        code = self._compile(scratch) if request.tool_id == "tool-native-cpp" else self._read(scratch)
        receipt = scratch / "execution.json"
        receipt.write_text("{}", encoding="utf-8")
        name = receipt.relative_to(self.run_root).as_posix()
        digest = "sha256:" + "c" * 64
        return ExecutionResult("appsec-review/container-execution/1", request.tool_id, "fixture", digest, digest, "argv", (), {},
                               "start", "end", code, False, False, False, False, name, name, name)

    def _compile(self, scratch: Path) -> int:
        folder, receipt = scratch / "analysis" / "ir", []
        folder.mkdir(parents=True)
        rows = json.loads((scratch / "replay-ir.json").read_text(encoding="utf-8"))
        self.compiled += rows
        for index, row in enumerate(rows):
            name, output = Path(row["file"]).stem, folder / f"tu-{index:04d}.ll"
            failed = name in self.rejects
            if not failed:
                shutil.copyfile(FIXTURES / "compiled" / f"{name}.ll", output)
            receipt.append({"index": index, "source": row["file"], "output": output.relative_to(scratch).as_posix(),
                            "exit_code": int(failed), "stderr": "x.cpp:1:2: error: unknown type name 'Foo'\n" if failed else "",
                            "timeout": False, "output_truncated": False})
        (folder / "receipt.json").write_text(json.dumps(receipt), encoding="utf-8")
        return 2 if self.rejects else 0

    def _read(self, scratch: Path) -> int:
        paths = json.loads((scratch / "request.json").read_text(encoding="utf-8"))["paths"]
        rows = [json.loads(json.dumps(row)) for row in FACTS if row["path"] in paths]
        for row in rows if self.edit else ():
            self.edit(row)
        (scratch / "facts.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        return self.scan_exit


def make_scope(run_root: Path, *, published: tuple[str, ...] = ("allocators",),
               built: tuple[str, ...] = ("allocators", "calls", "server")) -> IndexScope:
    """An accepted build whose compiled-analysis job published compiler IR for only some of its files."""
    case_root = run_root / "data" / "cpp" / "game"
    commands = [{"target_path": f"{name}.cpp", "compile_unit_id": f"unit-{name}", "output_path": f"build/{name}.o",
                 "directory": "/scratch/source", "arguments": ["clang++-18", "-c", f"/scratch/source/{name}.cpp"]} for name in built]
    folder, receipt = case_root / "analysis" / "ir", []
    folder.mkdir(parents=True)
    (case_root / "build").mkdir()
    shutil.copyfile(FIXTURES / "compiled" / "calls.o", case_root / "build" / "calls.o")
    rows = [{**row, "file": f"/scratch/source/{row['target_path']}"} for row in commands]
    for index, name in enumerate(built):
        if name in published:
            shutil.copyfile(FIXTURES / "compiled" / f"{name}.ll", folder / f"tu-{index:04d}.ll")
            receipt.append({"index": index, "source": rows[index]["file"], "output": f"analysis/ir/tu-{index:04d}.ll", "exit_code": 0})
    (case_root / "replay-ir.json").write_text(json.dumps(rows), encoding="utf-8")
    (folder / "receipt.json").write_text(json.dumps(receipt), encoding="utf-8")
    return IndexScope(SCOPE, "case", "cpp:.", ".", "a" * 64, case_root, (), tuple(commands), {})


class Run:
    def __init__(self, base: Path, monkeypatch: pytest.MonkeyPatch, *, scoped: bool = True, languages: str = "C++",
                 generated: tuple[str, ...] = (), **containers: Any):
        self.root = base / "2026-01-01-0001"
        self.root.mkdir()
        self.containers = Containers(self.root, **containers)
        scopes = [make_scope(self.root)] if scoped else []
        files = tuple({"path": row["path"], "sha256": row["sha256"], "language": languages, "disposition": "FIRST_PARTY"} for row in FACTS)
        accepted = {"handoff": {}, "handoff_sha256": "d" * 64, "result": {"outputs": {"catalog.projects": {"projects": {
            "build-1": {"skipped_generated_sources": list(generated)}}}}}}
        monkeypatch.setattr(job_module, "load_accepted_catalog", lambda _root: {
            "files": files, "source_fingerprint": "none", "catalog_handoff_sha256": "e" * 64})
        monkeypatch.setattr(job_module, "accepted_handoff", lambda _root, _job: SimpleNamespace() if scoped else None)
        monkeypatch.setattr(job_module, "accepted_cpp_scopes", lambda _root: (accepted, scopes, {}))
        attempt = self.root / "jobs" / JOB_ID / "default" / "attempt_0001"
        attempt.mkdir(parents=True)
        config = load_config(REPO_ROOT / "appsec-review.toml").job(JOB_ID)
        self.context = JobContext(
            run_id=self.root.name, attempt_id="attempt_0001", trigger="test", repository_root=REPO_ROOT, run_root=self.root,
            attempt_root=attempt, metadata_root=attempt, orchestration={}, config=config, events=EventLog(attempt / "events.jsonl"),
            target_root=FIXTURES / "source", produces=PRODUCES)
        self.attempt, self.outputs = attempt, {}

    def execute(self) -> dict[str, Any]:
        for unit in build_job(native_executor=self.containers, scan_executor=self.containers).units:
            step, task = unit.unit_id.split(".")
            folder = self.attempt / "steps" / step / task
            folder.mkdir(parents=True)
            self.outputs[unit.unit_id] = unit.handler(UnitContext(self.context, unit.unit_id, step, task, folder, self.outputs))
        self.context.close_gap_streams()
        return dict(self.outputs["acceptance.publish_handoff"])

    def rows(self, artifact: str) -> list[dict[str, Any]]:
        path = self.root / self.outputs["analyze.join_routes"]["artifacts"][artifact]["path"]
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def gaps(self) -> dict[str, list[dict[str, Any]]]:
        found: dict[str, list[dict[str, Any]]] = {}
        for gap in self.outputs["analyze.join_routes"]["gap_records"]:
            found.setdefault(gap["code"], []).append(gap)
        return found


def test_the_job_compiles_what_nobody_published_and_joins_every_route(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = Run(tmp_path, monkeypatch)
    published = run.execute()
    assert [Path(row["file"]).name for row in run.containers.compiled] == ["calls.cpp", "server.cpp"]
    assert {row["arguments"][0] for row in run.containers.compiled} == {"clang++-18"}, "the image has no plain clang++"
    assert published["terminal_status"] == "SUCCEEDED" and published["item_count"] == len(run.rows("memory_operations"))
    routes = {route for row in run.rows("memory_operations") for route in row["evidence"]}
    assert routes >= {"compiled", "source", "object_code"}
    assert {"fixed_pool", "arena", "ring", "free_list", "class_heap"} <= {row["kind"] for row in run.rows("memory_allocators")}
    compiled = {row["path"]: row["compiled"] for row in run.rows("memory_coverage")}
    assert compiled["calls.cpp"] != "no" and compiled["other_system.cpp"] == "no"
    evidence = json.loads((run.root / published["artifact"]["path"]).read_text(encoding="utf-8"))["compiled_units"]
    assert {item["route"] for item in evidence} == {"published", "emitted", "object_code"}
    assert all(file_sha256(run.root / item["path"]) == item["sha256"] for item in evidence)


def test_a_file_the_compiler_rejects_is_a_gap_and_keeps_its_source_evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = Run(tmp_path, monkeypatch, rejects=frozenset({"calls"}))
    run.execute()
    missing = {path: gap["message"] for gap in run.gaps()["memory_file_without_compiled_evidence"] for path in gap["paths"]}
    assert "unknown type name 'Foo'" in missing["calls.cpp"]
    states = {row["agreement"]["state"] for row in run.rows("memory_operations") if row["path"] == "calls.cpp"}
    assert states and "compiled_only" not in states


def test_a_reader_that_fails_leaves_the_compiled_records_and_says_so(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = Run(tmp_path, monkeypatch, scan_exit=137)
    run.execute()
    assert "stopped with exit code 137" in json.dumps(run.gaps()["memory_source_route_missing"])
    assert run.rows("memory_operations") and all("source" not in row["evidence"] for row in run.rows("memory_operations"))
    gaps = (run.attempt / "gaps.jsonl").read_text(encoding="utf-8").splitlines()
    assert any("memory_source_route_missing" in line for line in gaps)


def test_files_the_build_wrote_itself_are_named(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = Run(tmp_path, monkeypatch, generated=("build/protocol.cpp",))
    run.execute()
    gap, = run.gaps()["memory_generated_source_left_out"]
    assert gap["paths"] == ["build/protocol.cpp"]


def test_without_a_build_the_source_alone_is_used_and_nothing_is_confirmed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = Run(tmp_path, monkeypatch, scoped=False)
    published = run.execute()
    assert published["terminal_status"] == "SUCCEEDED" and not run.containers.compiled
    assert "memory_build_unavailable" in run.gaps()
    assert "confirmed" not in {row["status"] for row in run.rows("memory_allocators")}


def test_a_target_without_c_or_cpp_is_not_applicable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = Run(tmp_path, monkeypatch, scoped=False, languages="Python")
    assert run.execute()["terminal_status"] == "NOT_APPLICABLE"


def test_source_changed_after_acceptance_stops_the_job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = Run(tmp_path, monkeypatch, edit=lambda row: row.update(sha256="0" * 64))
    with pytest.raises(ValueError, match="source changed after the catalogue accepted it"):
        run.execute()
