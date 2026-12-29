"""Pre-walk production-path suite of job_debug_symbol_indexing, pending replacement (T-113).

These cases run the whole job with the production reader path: the real ``ContainerExporter``
over a fake container engine, the shipped configuration and container catalog, genuine fixture
binaries and recorded tool exports, 3 to 5 s per case; two cases drive a ``JobRunner`` claim. At
HEAD 308d8b75 ``test_production_reader_runs_inside_strict_job_scope`` fails for both targets with
``RetrievalIntegrityError: expected exactly one accepted handoff for job_artifact_indexing`` (the
hand-written ``_seed`` handoff is not admitted under the runner: stale fixture, not a regression
of this job); the other 25 cases pass. The code-level cases (``build_image_identity``, host-path
reader settings) moved to ``tests/unit/job_debug_symbol_indexing/test_settings.py``; the bounded
export-driver cases stay here with the execution path they exercise.
"""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import sys

import pytest

from appsec_review.config import load_config
from appsec_review.config.host_pins import HOST_PINS_ENV
from appsec_review.container_runtime.catalog import load_catalog
from appsec_review.container_runtime.executor import CommandOutcome, ContainerExecutor
from appsec_review.debug_symbols import _container_export as driver
from appsec_review.debug_symbols import execution
from appsec_review.jobs.job_debug_symbol_indexing import build_job, load_accepted_debug_symbols
from appsec_review.storage import atomic_json, file_sha256
from tests.integration.job_debug_symbol_indexing.test_debug_symbol_indexing_graph import _seed
from tests.handoff_fixture import write_fixture_handoff
from tests.test_debug_symbol_readers import export_pdb


ROOT = Path(__file__).resolve().parents[3]
FIXTURES = ROOT / "tests" / "fixtures" / "debug_symbols"
BUILD_IMAGE = "sha256:" + "d" * 64


class Engine:
    def __init__(self, output, *, build_exit=0, build_missing=False, substitute_image=False,
                 fallback_missing=False):
        self.output = output
        self.build_exit = build_exit
        self.build_missing = build_missing
        self.substitute_image = substitute_image
        self.fallback_missing = fallback_missing
        self.runs = []

    def __call__(self, argv, timeout):
        if tuple(argv[:3]) == ("docker", "rm", "--force"):
            return CommandOutcome(0, b"", b"")
        if tuple(argv[:3]) == ("docker", "container", "inspect"):
            return CommandOutcome(1, b"", f"No such container: {argv[3]}".encode())
        if tuple(argv[:3]) == ("docker", "image", "inspect"):
            image = argv[3]
            if image == BUILD_IMAGE and self.build_missing:
                return CommandOutcome(1, b"", b"not present")
            if image != BUILD_IMAGE and self.fallback_missing:
                return CommandOutcome(1, b"", b"not present")
            if image == BUILD_IMAGE and self.substitute_image:
                image = "sha256:" + "e" * 64
            return CommandOutcome(0, image.encode(), b"")
        assert tuple(argv[:2]) == ("docker", "run")
        self.runs.append(tuple(argv))
        image = argv[argv.index("--entrypoint") + 2]
        if image == BUILD_IMAGE and self.build_exit:
            return CommandOutcome(self.build_exit, b"", b"")
        for value in argv:
            if value.startswith("type=bind,src=") and ",dst=/scratch" in value:
                scratch = Path(value.split("src=", 1)[1].split(",dst=", 1)[0])
                (scratch / "export.bin").write_bytes(self.output)
        return CommandOutcome(0, b"", b"")


@pytest.fixture
def catalog():
    config = load_config(ROOT / "appsec-review.toml")
    return load_catalog(ROOT, resolved_config=json.loads(config.resolved_json))


def _production_seed(tmp_path, target="clang", **kwargs):
    config = load_config(ROOT / "appsec-review.toml", compiler_target=target)
    config = replace(config, runtime=replace(
        config.runtime, runs_dir=tmp_path, metadata_dir=tmp_path / "metadata"))
    context, artifacts, indexes = _seed(tmp_path, target, configuration=config, **kwargs)
    return replace(context, repository_root=ROOT, review_policy=config.review_policy), artifacts, indexes


def _run(tmp_path, monkeypatch, catalog, target="clang", *, produced=True, fixture=None,
         **engine_options):
    binary = "tiny.elf" if target == "clang" else (fixture or "tiny") + ".exe"
    context, _, _ = _production_seed(
        tmp_path, target, produced=produced, debug=target == "msvc",
        binary_bytes=(FIXTURES / binary).read_bytes(),
        debug_bytes=(FIXTURES / ((fixture or "tiny") + ".pdb")).read_bytes()
        if target == "msvc" else None,
    )
    context = replace(context, repository_root=ROOT)
    output = ((FIXTURES / "tiny.dwarf.txt").read_bytes() if target == "clang"
              else export_pdb(tmp_path, FIXTURES / ((fixture or "tiny") + ".pdb")))
    engine = Engine(output, **engine_options)
    monkeypatch.setattr("appsec_review.debug_symbols.readers._tool",
                        lambda *_: pytest.fail("production used a host executable"))
    factory = lambda image_catalog, run_root: ContainerExecutor(image_catalog, run_root, runner=engine)
    result = build_job(executor_factory=factory).execute(context)
    if "acceptance.publish_handoff" in result["outputs"]:
        import os
        atomic_json(context.attempt_root / "result.json", result)
        atomic_json(context.attempt_root / "status.json", {
            "schema": "appsec-review/instance-status/1",
            "run_id": context.run_id, "job_id": context.config.job_id, "instance": "default",
            "attempt_id": context.attempt_id, "source_fingerprint": context.source_fingerprint,
            "terminal_status": result["status"],
        })
        cur_link = context.attempt_root.parent / "current"
        if cur_link.is_symlink() or cur_link.exists():
            cur_link.unlink()
        os.symlink(context.attempt_root.name, cur_link)
    return context, result, engine


@pytest.mark.parametrize("target", ["clang", "msvc"])
def test_real_reader_contract_uses_exact_accepted_build_image(tmp_path, monkeypatch, catalog, target):
    context, result, engine = _run(tmp_path, monkeypatch, catalog, target)
    assert result["failed_units"] == []
    assert result["outputs"]["acceptance.publish_handoff"]["item_count"] > 0
    assert len(engine.runs) == 1
    argv = engine.runs[0]
    assert argv[argv.index("--entrypoint") + 1:argv.index("--entrypoint") + 3] == (
        "/usr/bin/python3", BUILD_IMAGE)
    assert argv[argv.index("--entrypoint") + 3:argv.index("--entrypoint") + 6] == (
        "-I", "-S", "-B")
    assert argv[argv.index("--network") + 1] == "none"
    assert "--read-only" in argv and "--cap-drop" in argv
    assert argv[argv.index("--security-opt") + 1] == "no-new-privileges"
    assert argv[argv.index("--ulimit") + 1] == "fsize=2147483649:2147483649"
    mounts = [value for value in argv if value.startswith("type=bind,src=")]
    assert sum(",readonly" not in value for value in mounts) == 1
    assert any(",dst=/target,readonly" in value for value in mounts)
    assert any(",dst=/opt/appsec/debug-symbol-export.py,readonly" in value for value in mounts)
    summary = load_accepted_debug_symbols(context.run_root)
    raw = json.loads((context.run_root / summary["reader_evidence"]["path"]).read_text())
    attempt = raw["artifacts"][0]["reader_executions"][0]
    assert attempt["image_id"] == BUILD_IMAGE and attempt["environment"] == "build"
    assert attempt["outcome"] == "succeeded"
    assert (context.run_root / attempt["execution"]["path"]).is_file()
    events = context.events.path.read_text()
    assert "DEBUG_SYMBOL_READER_COMPLETED" in events
    assert "private-program" not in events


@pytest.mark.parametrize("options,reason", [
    ({"build_exit": 42}, "tool_unavailable"),
    ({"build_exit": 127}, "tool_unavailable"),
    ({"build_exit": 125}, "image_incompatible"),
    ({"build_missing": True}, "image_unavailable"),
])
def test_legacy_or_incompatible_build_image_uses_pinned_managed_reader(
        tmp_path, monkeypatch, catalog, options, reason):
    context, result, engine = _run(tmp_path, monkeypatch, catalog, **options)
    assert result["failed_units"] == []
    assert result["outputs"]["acceptance.publish_handoff"]["item_count"] > 0
    assert engine.runs[-1][engine.runs[-1].index("--entrypoint") + 2] == (
        catalog.tool("tool-native-cpp").expected_image_id)
    assert "DEBUG_SYMBOL_READER_FALLBACK" in context.events.path.read_text()
    assert reason in context.events.path.read_text()


@pytest.mark.parametrize("target", ["clang", "msvc"])
def test_prebuilt_artifacts_need_no_host_tool_settings(tmp_path, monkeypatch, catalog, target):
    context, result, engine = _run(tmp_path, monkeypatch, catalog, target, produced=False)
    assert result["failed_units"] == []
    assert result["outputs"]["acceptance.publish_handoff"]["item_count"] > 0
    assert len(engine.runs) == 1
    assert BUILD_IMAGE not in engine.runs[0]


def test_container_image_substitution_is_fatal_not_a_fallback(tmp_path, monkeypatch, catalog):
    _, result, engine = _run(tmp_path, monkeypatch, catalog, substitute_image=True)
    assert result["failed_units"] == ["extract.clang_dwarf"]
    assert "acceptance.publish_handoff" not in result["outputs"]
    assert engine.runs == []


def test_missing_managed_reader_is_unavailable_not_empty_success(tmp_path, monkeypatch, catalog):
    context, result, _ = _run(
        tmp_path, monkeypatch, catalog, build_exit=42, fallback_missing=True)
    assert result["status"] == "COMPLETED_WITH_GAPS"
    output = result["outputs"]["acceptance.publish_handoff"]
    assert output["item_count"] == 0
    assert "image_unavailable" in " ".join(output["gaps"])
    assert "DEBUG_SYMBOL_ARTIFACT_FAILED" in context.events.path.read_text()


@pytest.mark.parametrize("code,gap", [(43, "tool_failed"), (44, "tool_timeout"), (45, "output_limit")])
def test_export_failures_are_explicit_and_do_not_change_environments(
        tmp_path, monkeypatch, catalog, code, gap):
    _, result, engine = _run(tmp_path, monkeypatch, catalog, build_exit=code)
    assert result["status"] == "COMPLETED_WITH_GAPS"
    assert gap in " ".join(result["outputs"]["acceptance.publish_handoff"]["gaps"])
    assert result["outputs"]["acceptance.publish_handoff"]["item_count"] == 0
    assert len(engine.runs) == 1


def test_execution_receipts_are_hash_bound_to_accepted_symbols(tmp_path, monkeypatch, catalog):
    context, _, _ = _run(tmp_path, monkeypatch, catalog)
    summary = load_accepted_debug_symbols(context.run_root)
    raw = json.loads((context.run_root / summary["reader_evidence"]["path"]).read_text())
    receipt = raw["artifacts"][0]["reader_executions"][0]["execution"]
    _rp = context.run_root / receipt["path"]; _rp.parent.chmod(0o755); _rp.chmod(0o644); _rp.write_text("{}")
    with pytest.raises(ValueError, match="integrity"):
        load_accepted_debug_symbols(context.run_root)


@pytest.mark.parametrize("target", ["clang", "msvc"])
def test_production_reader_runs_inside_strict_job_scope(tmp_path, monkeypatch, catalog, target):
    from appsec_review.config import load_config
    from appsec_review.runtime import JobRunner
    from appsec_review.runtime.scope import review_scope
    from tests.integration.job_debug_symbol_indexing.test_debug_symbol_indexing_graph import RUN_ID, SNAPSHOT

    config = load_config(ROOT / "appsec-review.toml", compiler_target=target)
    config = replace(config, runtime=replace(config.runtime, runs_dir=tmp_path,
                                             metadata_dir=tmp_path / "metadata"))
    binary = "tiny.elf" if target == "clang" else "tiny.exe"
    context, _, _ = _seed(
        tmp_path, target, run_name=RUN_ID, debug=target == "msvc", produced=True,
        binary_bytes=(FIXTURES / binary).read_bytes(),
        debug_bytes=(FIXTURES / "tiny.pdb").read_bytes() if target == "msvc" else None,
        configuration=config)
    engine = Engine((FIXTURES / "tiny.dwarf.txt").read_bytes() if target == "clang"
                    else export_pdb(tmp_path, FIXTURES / "tiny.pdb"))
    factory = lambda image_catalog, run_root: ContainerExecutor(image_catalog, run_root, runner=engine)
    job = build_job(executor_factory=factory)
    result = JobRunner(config).run(job, run_id=RUN_ID, target_root=tmp_path,
                                   source_fingerprint=SNAPSHOT)
    assert (result["status"]["terminal_status"] if isinstance(result["status"], dict) else result["status"]) in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}
    pub = result["result"]["outputs"]["acceptance.publish_handoff"]
    assert pub["item_count"] > 0
    assert len(engine.runs) == 1
    decision = json.loads((Path(result["attempt_root"]) / "out/target_decision/decision.json").read_bytes())
    assert decision["execution"]["release_id"] == "debug-symbol-readers-3"
    assert decision["execution"]["schema"].endswith("/2")
    out_files = [p for p in (Path(result["attempt_root"]) / "out").rglob("*") if p.is_file()]
    assert out_files and not any("provisioning/" in p.as_posix() for p in out_files)
    with review_scope(ROOT, context.run_root, tmp_path):
        with pytest.raises(ValueError, match="supplied platform payload hashing"):
            file_sha256(catalog.tool("tool-native-cpp").manifest_path)
        assert file_sha256(out_files[0])


def test_launcher_staging_substitution_is_rejected(tmp_path, monkeypatch, catalog):
    context, _, _ = _production_seed(tmp_path)
    context = replace(context, repository_root=ROOT)
    from appsec_review.runtime import UnitContext
    unit = UnitContext(context, "extract.clang_dwarf", "extract", "clang_dwarf",
                       context.attempt_root / "steps/extract/tasks/clang_dwarf", {})
    exporter = execution.ContainerExporter(
        unit, execution.execution_plan(ROOT, context.run_root), None, "fixture")
    exporter.launcher.chmod(0o644)
    exporter.launcher.write_bytes(b"substituted")
    with pytest.raises(execution.SymbolIntegrityError, match="launcher identity changed"):
        exporter("llvm_dwarfdump", execution.ARGUMENTS["llvm_dwarfdump"],
                 FIXTURES / "tiny.elf", timeout_seconds=1, max_output_bytes=1024)


def test_exporter_rejects_an_image_different_from_the_frozen_plan(tmp_path):
    from appsec_review.runtime import UnitContext

    context, _, _ = _production_seed(tmp_path)
    unit = UnitContext(context, "extract.clang_dwarf", "extract", "clang_dwarf",
                       context.attempt_root / "steps/extract/tasks/clang_dwarf", {})
    plan = execution.execution_plan(ROOT, context.run_root)
    plan["fallback"]["image_id"] = "sha256:" + "f" * 64
    with pytest.raises(execution.SymbolIntegrityError, match="execution plan changed"):
        execution.ContainerExporter(unit, plan, None, "fixture")


def test_decision_and_export_keep_frozen_binding_when_host_pins_disappear(tmp_path, monkeypatch):
    from appsec_review.runtime.scope import review_scope

    context, _, _ = _production_seed(
        tmp_path, binary_bytes=(FIXTURES / "tiny.elf").read_bytes())
    plan = execution.execution_plan(ROOT, context.run_root)
    engine = Engine((FIXTURES / "tiny.dwarf.txt").read_bytes())
    factory = lambda image_catalog, run_root: ContainerExecutor(image_catalog, run_root, runner=engine)
    monkeypatch.setenv(HOST_PINS_ENV, str(tmp_path / "missing-host-pins.toml"))
    with review_scope(ROOT, context.run_root, None):
        result = build_job(executor_factory=factory).execute(context)
    assert result["failed_units"] == []
    assert result["outputs"]["acceptance.publish_handoff"]["item_count"] > 0
    assert len(engine.runs) == 1
    assert engine.runs[0][engine.runs[0].index("--entrypoint") + 2] == plan["fallback"]["image_id"]
    decision = json.loads((context.attempt_root / "out/target_decision/decision.json").read_bytes())
    assert decision["execution"] == plan


@pytest.mark.parametrize("fixture", ["msvc-tiny", "msvc-inline"])
def test_genuine_msvc_artifacts_flow_through_image_exporter(tmp_path, monkeypatch, catalog, fixture):
    _, result, engine = _run(tmp_path, monkeypatch, catalog, "msvc", fixture=fixture)
    assert result["failed_units"] == []
    assert result["outputs"]["acceptance.publish_handoff"]["item_count"] > 0
    assert len(engine.runs) == 1


def test_fresh_execution_attempts_cannot_alias_previous_receipt_shards(
        tmp_path, monkeypatch, catalog):
    context, first, engine = _run(tmp_path, monkeypatch, catalog)
    next_root = context.attempt_root.with_name("attempt_0002")
    next_root.mkdir()
    context = replace(context, attempt_id="attempt_0002", attempt_root=next_root)
    factory = lambda image_catalog, run_root: ContainerExecutor(image_catalog, run_root, runner=engine)
    second = build_job(executor_factory=factory).execute(context)
    assert second["failed_units"] == []
    initial = first["outputs"]["extract.clang_dwarf"]["indexes"][0]
    latest = second["outputs"]["extract.clang_dwarf"]["indexes"][0]
    assert initial["fingerprint"] != latest["fingerprint"]
    assert initial["relative_path"] != latest["relative_path"]


def test_runtime_failures_are_not_misclassified_as_missing_images(tmp_path, monkeypatch, catalog):
    context, _, _ = _production_seed(
        tmp_path, binary_bytes=(FIXTURES / "tiny.elf").read_bytes(), produced=True)
    context = replace(context, repository_root=ROOT)

    class BrokenExecutor(ContainerExecutor):
        def execute(self, request):
            raise RuntimeError("private admission failure")

    result = build_job(executor_factory=BrokenExecutor).execute(context)
    assert result["status"] == "COMPLETED_WITH_GAPS"
    assert "reader_failed: RuntimeError" in " ".join(
        result["outputs"]["acceptance.publish_handoff"]["gaps"])
    assert "DEBUG_SYMBOL_READER_FALLBACK" not in context.events.path.read_text()


@pytest.mark.parametrize("script,maximum,timeout,code", [
    ("print('metadata')", 100, 5, 0),
    ("raise SystemExit(1)", 100, 5, 43),
    ("import time; time.sleep(2)", 100, 0.02, 44),
    ("print('x' * 100)", 16, 5, 45),
])
def test_bounded_export_driver(tmp_path, monkeypatch, script, maximum, timeout, code):
    tool = tmp_path / "fake_reader.py"
    tool.write_text(script)
    monkeypatch.setitem(driver.TOOLS, "llvm_dwarfdump", sys.executable)
    monkeypatch.setitem(driver.ARGUMENTS, "llvm_dwarfdump", (str(tool),))
    result = driver.export("llvm_dwarfdump", tmp_path / "input", tmp_path / "export.bin",
                           maximum, timeout)
    assert result == code


def test_export_driver_never_searches_path(tmp_path, monkeypatch):
    monkeypatch.setitem(driver.TOOLS, "llvm_dwarfdump", str(tmp_path / "not-installed"))
    assert driver.export("llvm_dwarfdump", tmp_path / "input", tmp_path / "export.bin", 100, 2) == 42
