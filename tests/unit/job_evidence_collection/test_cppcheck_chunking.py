from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import xml.etree.ElementTree as ET

import pytest

from appsec_review.jobs.job_evidence_collection import job as ec_job
from appsec_review.jobs.job_evidence_collection.adapters import Applicability, ScanCatalog, adapter_registry
from appsec_review.jobs.job_evidence_collection.job import (
    _InvocationOutcome,
    _merge_cppcheck_outputs,
    _plan_invocations,
)
from tests.unit.job_evidence_collection.support import ROOT, FakeExecutor, attempt_scope, make_unit_context


def test_plan_invocations_chunks_cppcheck_source_mode_only_without_compile_database() -> None:
    adapter = adapter_registry()["tool-cppcheck"]
    files = tuple(f"src/file_{idx:03d}.c" for idx in range(5))
    catalog = ScanCatalog(
        source_fingerprint="fp-1",
        handoff_sha256="a" * 64,
        files=tuple({"path": path, "sha256": "b" * 64} for path in files),
        compile_commands=(),
        projects=(),
        target_root=None,
    )
    source_sel = Applicability(True, "source mode", files, "cpp_source_without_build_context")
    chunks = _plan_invocations(adapter, catalog, source_sel, (), max_lockfiles=50, max_cppcheck_files=2)
    assert [inv.chunk_index for inv in chunks] == [1, 2, 3]
    assert [inv.selection.files for inv in chunks] == [
        ("src/file_000.c", "src/file_001.c"),
        ("src/file_002.c", "src/file_003.c"),
        ("src/file_004.c",),
    ]
    assert chunks[0].subject == " for source chunk 1/3 (2 file(s))"

    # Single-chunk source mode stays unpartitioned.
    single = _plan_invocations(adapter, catalog, source_sel, (), max_lockfiles=50, max_cppcheck_files=10)
    assert len(single) == 1 and single[0].chunk_index is None and not single[0].partitioned

    # Compile-database mode stays a single --project invocation regardless of file count.
    db_sel = Applicability(
        True,
        "compile db",
        files,
        "cpp_compile_database",
        families={"compile_database": ("build/compile_commands.json",)},
    )
    db_inv = _plan_invocations(adapter, catalog, db_sel, (), max_lockfiles=50, max_cppcheck_files=2)
    assert len(db_inv) == 1 and db_inv[0].chunk_index is None and not db_inv[0].partitioned


def test_merge_cppcheck_outputs_combines_valid_xml_v2_chunks(tmp_path: Path) -> None:
    unit, _catalog, _events = make_unit_context(
        tmp_path,
        unit_id="source_sast.cppcheck_scan",
        target_files={"src/a.c": b"int a(void) { return 0; }\n", "src/b.c": b"int b(void) { return 0; }\n"},
    )
    c1 = tmp_path / "c1.xml"
    c2 = tmp_path / "c2.xml"
    c1.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<results version="2"><cppcheck version="2.22.0"/><errors>'
        '<error id="nullPointer" severity="error" msg="Null pointer" verbose="Null pointer" cwe="476">'
        '<location file="/target/src/a.c" line="1" column="1"/></error>'
        '</errors></results>\n',
        encoding="utf-8",
    )
    c2.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<results version="2"><cppcheck version="2.22.0"/><errors>'
        '<error id="arrayIndexOutOfBounds" severity="error" msg="OOB" verbose="OOB" cwe="787">'
        '<location file="/target/src/b.c" line="1" column="1"/></error>'
        '</errors></results>\n',
        encoding="utf-8",
    )
    merged = _merge_cppcheck_outputs(
        unit,
        [_InvocationOutcome(output=c1), _InvocationOutcome(output=None), _InvocationOutcome(output=c2)],
    )
    root = ET.fromstring(merged.read_bytes().decode("utf-8"))
    assert root.tag == "results" and root.get("version") == "2"
    assert root.find("cppcheck") is not None
    records = adapter_registry()["tool-cppcheck"].parse(merged.read_bytes())
    assert [r["rule_id"] for r in records] == ["nullPointer", "arrayIndexOutOfBounds"]


@pytest.mark.parametrize("tool_id", ["tool-cppcheck", "tool-opengrep"])
def test_oom_killed_batch_is_halved_until_only_the_oversized_file_is_a_gap(tmp_path: Path, tool_id: str) -> None:
    files = [f"src/f{index}.c" for index in range(5)]
    unit, catalog, _events = make_unit_context(
        tmp_path, unit_id=f"source_sast.{tool_id.removeprefix('tool-')}_scan",
        target_files={path: f"int f{index}(void) {{ return 0; }}\n" for index, path in enumerate(files)},
        settings_override={"tool_retries": 1})
    launches: list[tuple[str, ...]] = []

    class MemoryBoundExecutor(FakeExecutor):
        def execute(self, request):
            result = super().execute(request)
            launched = tuple(path for path in files if any(arg.endswith(path) for arg in request.argv))
            launches.append(launched)
            if files[3] in launched:
                return replace(result, exit_code=137, oom_killed=True)
            return result

    with attempt_scope(unit):
        out = ec_job._execute_tool(
            unit, adapter_registry()[tool_id], catalog,
            lambda u: MemoryBoundExecutor(ROOT, u.job.run_root, []), None)

    # The killed batch is never repeated; only the single file that cannot be split is run again.
    # Cppcheck first moves that file to a header-isolated launch.
    rescanned = tool_id == "tool-cppcheck"
    assert launches == [tuple(files), tuple(files[:3]), tuple(files[3:]), *(
        [(files[3],), (files[4],), (files[3],), (files[3],)] if rescanned
        else [(files[3],), (files[3],), (files[4],)])]
    assert out["terminal_status"] == "PARTIAL"
    assert [(row["terminal_status"], row["file_count"]) for row in out["invocations"]] == [
        ("SPLIT", 5), ("SUCCEEDED", 3), ("SPLIT", 2), *(
            [("RESCANNED", 1), ("SUCCEEDED", 1), ("FAILED", 1)] if rescanned
            else [("FAILED", 1), ("SUCCEEDED", 1)])]
    killed = [gap for gap in out["gaps"] if "OOM-killed" in gap]
    assert killed and all(files[3] in gap for gap in killed)


def test_recovered_oom_split_leaves_no_gap(tmp_path: Path) -> None:
    files = [f"src/f{index}.c" for index in range(4)]
    unit, catalog, _events = make_unit_context(
        tmp_path, unit_id="source_sast.cppcheck_scan",
        target_files={path: "int f(void) { return 0; }\n" for path in files})

    class SmallBatchExecutor(FakeExecutor):
        def execute(self, request):
            result = super().execute(request)
            launched = [path for path in files if any(arg.endswith(path) for arg in request.argv)]
            return replace(result, exit_code=137, oom_killed=True) if len(launched) > 2 else result

    with attempt_scope(unit):
        out = ec_job._execute_tool(
            unit, adapter_registry()["tool-cppcheck"], catalog,
            lambda u: SmallBatchExecutor(ROOT, u.job.run_root, []), None)
    assert [row["terminal_status"] for row in out["invocations"]] == ["SPLIT", "SUCCEEDED", "SUCCEEDED"]
    assert not any("OOM-killed" in gap for gap in out["gaps"])
    assert out["terminal_status"] == "SUCCEEDED"


def _run_timing_out(tmp_path: Path, *, file_count: int, batch: int, times_out) -> tuple[dict, list]:
    """Run Cppcheck where ``times_out(isolated, files)`` decides which launches time out."""
    files = [f"src/f{index:02d}.c" for index in range(file_count)]
    unit, catalog, _events = make_unit_context(
        tmp_path, unit_id="source_sast.cppcheck_scan",
        target_files={path: "int f(void) { return 0; }\n" for path in files},
        settings_override={"tool_retries": 1, "cppcheck_max_files_per_invocation": batch})
    launches: list[tuple[bool, int]] = []

    class SlowExecutor(FakeExecutor):
        def execute(self, request):
            result = super().execute(request)
            launched = [path for path in files if any(arg.endswith(path) for arg in request.argv)]
            isolated = "scanner-inputs" in str(request.target_root)
            launches.append((isolated, len(launched)))
            return replace(result, timed_out=True) if times_out(isolated, launched) else result

    with attempt_scope(unit):
        out = ec_job._execute_tool(
            unit, adapter_registry()["tool-cppcheck"], catalog,
            lambda u: SlowExecutor(ROOT, u.job.run_root, []), None)
    return out, launches


def test_timed_out_cppcheck_batch_is_rescanned_without_repository_headers(tmp_path: Path) -> None:
    out, launches = _run_timing_out(
        tmp_path, file_count=4, batch=2, times_out=lambda isolated, files: not isolated and "src/f00.c" in files)
    assert launches == [(False, 2), (False, 2), (True, 2)]
    assert [row["terminal_status"] for row in out["invocations"]] == ["RESCANNED", "SUCCEEDED", "SUCCEEDED"]
    assert out["terminal_status"] == "PARTIAL"
    assert any("scanned 2 file(s) without repository headers" in gap for gap in out["gaps"])
    assert not any("timed out" in gap for gap in out["gaps"])


def test_repeated_header_timeouts_start_the_remaining_batches_isolated(tmp_path: Path) -> None:
    out, launches = _run_timing_out(
        tmp_path, file_count=6, batch=1, times_out=lambda isolated, _files: not isolated)
    assert launches == [(False, 1)] * 3 + [(True, 1)] * 6
    assert any("scanned 6 file(s) without repository headers" in gap for gap in out["gaps"])


def test_isolated_timeouts_are_halved_then_stop_with_a_named_gap(tmp_path: Path) -> None:
    out, launches = _run_timing_out(
        tmp_path / "halved", file_count=4, batch=2,
        times_out=lambda isolated, files: "src/f00.c" in files)
    assert (True, 1) in launches
    assert sum("timed out" in gap for gap in out["gaps"]) >= 1
    succeeded = sum(row["file_count"] for row in out["invocations"] if row["terminal_status"] == "SUCCEEDED")
    assert succeeded == 3

    out, launches = _run_timing_out(tmp_path / "stopped", file_count=20, batch=1, times_out=lambda *_: True)
    assert sum(isolated for isolated, _count in launches) == ec_job.MAX_ISOLATED_TIMEOUTS
    assert sum("was not run" in gap for gap in out["gaps"]) == 20 - ec_job.MAX_ISOLATED_TIMEOUTS
    assert out["terminal_status"] == "FAILED"


@pytest.mark.parametrize(("tool_id", "memory"), [
    ("tool-cppcheck", "2g"), ("tool-opengrep", "3g"), ("tool-semgrep", "3g")])
def test_source_scanners_run_under_their_own_memory_limit(tmp_path: Path, tool_id: str, memory: str) -> None:
    unit, catalog, _events = make_unit_context(
        tmp_path, unit_id=f"source_sast.{tool_id.removeprefix('tool-')}_scan",
        target_files={"src/a.c": "int a(void) { return 0; }\n"})
    limits: list[str | None] = []

    class RecordingExecutor(FakeExecutor):
        def execute(self, request):
            limits.append(request.memory)
            return super().execute(request)

    with attempt_scope(unit):
        ec_job._execute_tool(unit, adapter_registry()[tool_id], catalog,
                             lambda u: RecordingExecutor(ROOT, u.job.run_root, []), None)
    assert limits == [memory]
