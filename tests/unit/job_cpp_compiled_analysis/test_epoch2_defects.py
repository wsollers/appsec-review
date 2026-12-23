"""Regression tests for Epoch 2 job_cpp_compiled_analysis causal defects N1-N7, sysroot staging, and gap rollup."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.container_runtime.build_executor import BuildCommandResult
from appsec_review.container_runtime.catalog import load_catalog
from appsec_review.jobs.job_cpp_compiled_analysis import build_job, job as cpp_job
from appsec_review.retrieval import IndexBuilder, IndexIdentity, write_manifest
from appsec_review.runtime import UnitExecutor
from appsec_review.runtime.artifacts import GapStreamWriter, unit_step_dir
from appsec_review.storage import atomic_json, file_sha256
from tests.unit.job_cpp_compiled_analysis.test_job_pipeline import (
    ROOT,
    _exec_result,
    _make_unit,
    _write_language_build_handoff,
)


def _load_container_native_module():
    driver_path = ROOT / "containers" / "tools" / "native-cpp" / "native.py"
    spec = importlib.util.spec_from_file_location("container_native_cpp_driver", driver_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_n1_skipped_na_secondary_receipt_excluded_when_primary_present(tmp_path: Path) -> None:
    unit = _make_unit(tmp_path, "plan.accepted_cpp_plan")
    (unit.job.target_root / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    primary_receipt = {
        "build_unit_id": "build-unit-primary",
        "family": "native",
        "root": ".",
        "build_system": "meson",
        "terminal_status": "SUCCEEDED",
    }
    secondary_receipt = {
        "build_unit_id": "build-unit-secondary",
        "family": "native",
        "root": ".",
        "build_system": "autotools",
        "terminal_status": "SKIPPED_NA",
        "processing_decisions": [
            {
                "disposition": "SKIPPED_NA",
                "reason_code": "CAPTURE_AUTHORITY_SECONDARY",
            }
        ],
    }
    accepted = {
        "language_build_handoff_sha256": "1" * 64,
        "receipts": [primary_receipt, secondary_receipt],
    }

    actions = cpp_job.native_analysis_actions(accepted, unit.job.target_root)
    assert [item["build_unit_id"] for item in actions] == ["build-unit-primary"]
    assert actions[0]["project_id"] == "cpp:."
    assert cpp_job._skipped_native_units(accepted) == [
        {
            "build_unit_id": "build-unit-secondary",
            "root": ".",
            "build_system": "autotools",
            "terminal_status": "SKIPPED_NA",
            "disposition": "SKIPPED_NA",
            "reason_code": "CAPTURE_AUTHORITY_SECONDARY",
        }
    ]


def test_n1_all_skipped_na_receipts_make_job_not_applicable(tmp_path: Path) -> None:
    unit = _make_unit(tmp_path, "plan.accepted_cpp_plan")
    (unit.job.target_root / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    _write_language_build_handoff(
        unit.job.run_root,
        unit.job.source_fingerprint,
        [
            {
                "schema": "appsec-review/language-build-receipt/1",
                "build_unit_id": "build-unit-secondary",
                "family": "native",
                "root": ".",
                "build_system": "autotools",
                "terminal_status": "SKIPPED_NA",
                "processing_decisions": [
                    {
                        "disposition": "SKIPPED_NA",
                        "reason_code": "CAPTURE_AUTHORITY_SECONDARY",
                    }
                ],
            }
        ],
    )
    job_def = build_job(executor_factory=lambda _u: SimpleNamespace())
    handlers = {u.unit_id: u.handler for u in job_def.units}
    plan_res = handlers["plan.accepted_cpp_plan"](unit)
    assert plan_res["terminal_status"] == "NOT_APPLICABLE"
    assert plan_res["plan"]["project_count"] == 0
    assert plan_res["plan"]["not_applicable_units"][0]["build_unit_id"] == "build-unit-secondary"
    assert plan_res["plan"]["not_applicable_units"][0]["reason_code"] == "CAPTURE_AUTHORITY_SECONDARY"

    unit._store["plan.accepted_cpp_plan"] = plan_res
    prep_res = handlers["prepare.projects"](unit)
    assert prep_res["terminal_status"] == "NOT_APPLICABLE"
    assert prep_res["projects"] == {}

    unit._store["prepare.projects"] = prep_res
    cat_res = handlers["catalog.projects"](unit)
    assert cat_res["terminal_status"] == "NOT_APPLICABLE"
    assert cat_res["projects"] == {}


def test_n3_stage_build_sysroot_scrubs_symlinks_falls_back_and_rewrites_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    case_root = tmp_path / "case"
    (case_root / "source" / "src").mkdir(parents=True)
    (case_root / "source" / "src" / "gui.c").write_text("#include <gtk/gtk.h>\nint f(void){return 0;}\n", encoding="utf-8")
    (case_root / "build").mkdir(parents=True)

    attempted_tags: list[str] = []

    class _FakeBuildExecutor:
        def __init__(self, profile, **_kwargs):
            self.profile = profile

        def resolve(self) -> None:
            attempted_tags.append(self.profile.tag)
            if self.profile.tag.startswith("appsec-review-project-native:"):
                raise RuntimeError("ephemeral derived image was untagged")

        def execute(self, _argv, *, workspace: Path, **_kwargs):
            inc = workspace / "usr" / "include" / "gtk-4.0" / "gtk"
            inc.mkdir(parents=True, exist_ok=True)
            (inc / "gtk.h").write_text("#pragma once\n", encoding="utf-8")
            multiarch = workspace / "usr" / "include" / "x86_64-linux-gnu" / "bits"
            multiarch.mkdir(parents=True, exist_ok=True)
            (multiarch / "types.h").write_text("#pragma once\n", encoding="utf-8")
            lib_inc = workspace / "usr" / "lib" / "x86_64-linux-gnu" / "glib-2.0" / "include"
            lib_inc.mkdir(parents=True, exist_ok=True)
            (lib_inc / "glibconfig.h").write_text("#pragma once\n", encoding="utf-8")
            escape_link = workspace / "usr" / "include" / "escape.h"
            escape_link.symlink_to("/etc/passwd")
            return BuildCommandResult(
                argv=tuple(_argv), exit_code=0, stdout=b"", stderr=b"", timed_out=False,
            )

    monkeypatch.setattr(cpp_job, "BuildContainerExecutor", _FakeBuildExecutor)

    receipt = {
        "build_unit_id": "unit-gui",
        "family": "native",
        "accepted_image": {
            "schema": "appsec-review/project-build-image/2",
            "customized": True,
            "family": "native",
            "image_tag": "appsec-review-project-native:ebc017fdbc9cccf0c6722e92",
            "image_id": "sha256:" + "d" * 64,
            "base_image_id": "sha256:" + "b" * 64,
        },
    }
    digest = cpp_job.stage_build_sysroot(case_root, receipt, repository_root=ROOT)
    assert digest is not None and len(digest) == 64
    assert attempted_tags == [
        "appsec-review-project-native:ebc017fdbc9cccf0c6722e92",
        "appsec-review/build-native:1.0.0",
    ]
    assert (case_root / "sysroot" / "usr" / "include" / "gtk-4.0" / "gtk" / "gtk.h").is_file()
    assert not (case_root / "sysroot" / "usr" / "include" / "escape.h").exists()

    sanitized = cpp_job._sanitize_arguments(
        {
            "directory": "/workspace/build",
            "file": "/workspace/source/src/gui.c",
            "arguments": [
                "cc",
                "-I/usr/include/gtk-4.0",
                "-isystem",
                "/usr/include/glib-2.0",
                "-I/usr/lib/x86_64-linux-gnu/glib-2.0/include",
                "-I/usr/include/c++/13",
                "-fdiagnostics-color=always",
                "-c",
                "/workspace/source/src/gui.c",
            ],
        },
        case_root,
        "/scratch/source/src/gui.c",
        mapping={"root": "."},
    )
    assert "-fdiagnostics-color=always" not in sanitized
    assert "-I/scratch/sysroot/usr/include/gtk-4.0" in sanitized
    assert "/scratch/sysroot/usr/include/glib-2.0" in sanitized
    assert "-I/scratch/sysroot/usr/lib/x86_64-linux-gnu/glib-2.0/include" in sanitized
    # Toolchain C++ stdlib headers remain untouched in the replay image.
    assert "-I/usr/include/c++/13" in sanitized


def test_n3_infer_uses_keep_going_rewrites_sysroot_and_flags_zero_captured(tmp_path: Path) -> None:
    unit = _make_unit(tmp_path, "infer.projects")
    case_root = cpp_job._case_root(unit, "unit-1")
    (case_root / "source" / "src").mkdir(parents=True)
    src_file = case_root / "source" / "src" / "a.c"
    src_file.write_text("int a(void){return 0;}\n", encoding="utf-8")
    (unit.job.target_root / "src").mkdir(parents=True, exist_ok=True)
    (unit.job.target_root / "src" / "a.c").write_text("int a(void){return 0;}\n", encoding="utf-8")
    (case_root / "build").mkdir(parents=True)
    compile_db_file = case_root / "normalized-compile-commands.json"

    compile_commands = [
        {
            "directory": "/scratch/build",
            "file": "/scratch/source/src/a.c",
            "target_path": "src/a.c",
            "arguments": ["clang-18", "-I/scratch/sysroot/usr/include/gtk-4.0", "-c", "/scratch/source/src/a.c"],
        }
    ]
    atomic_json(compile_db_file, compile_commands)
    cat = {
        "mapping": {
            "project_id": "cpp:.",
            "root": ".",
            "case_snapshot": "f" * 64,
            "files": [
                {
                    "scratch_path": "source/src/a.c",
                    "target_path": "src/a.c",
                    "sha256": file_sha256(src_file),
                }
            ],
            "build_files": [],
        },
        "compile_database": cpp_job._artifact(unit.job.run_root, compile_db_file),
        "compile_commands": compile_commands,
    }

    db = cpp_job._infer_compile_database(cat)
    assert db[0]["directory"] == "/target/build"
    assert db[0]["file"] == "/target/source/src/a.c"
    assert "-I/target/sysroot/usr/include/gtk-4.0" in db[0]["arguments"]

    captured_reqs = []

    class _FakeExec:
        def execute(self, req):
            captured_reqs.append(req)
            res = _exec_result(unit.job.run_root, req.scratch_root, tool_id="tool-infer", exit_code=0)
            (req.scratch_root / "infer-out").mkdir(parents=True, exist_ok=True)
            (req.scratch_root / "infer-out" / "logs").write_text("There was nothing to analyze.\n", encoding="utf-8")
            (req.scratch_root / "infer-out" / "report.json").write_text("[]", encoding="utf-8")
            return res

    infer_exec = cpp_job._run_infer(unit, "unit-1", cat, executor_factory=lambda _u: _FakeExec())
    assert "--keep-going" in captured_reqs[0].argv
    infer_res = cpp_job._infer_index(unit, "unit-1", cat, infer_exec)
    assert any("Infer captured 0 of 1 source files" in g for g in infer_res["gaps"])
    cat["compile_commands"][0]["dropped_options"] = ["@more.rsp"]
    affected = cpp_job._infer_index(unit, "unit-1", cat, infer_exec)
    assert set(affected["gaps"]) - set(infer_res["gaps"]) == set(cpp_job.lost_context_gaps(compile_commands)) != set()


def test_n3_ansi_sequences_stripped_from_replay_failure_diagnostics(tmp_path: Path) -> None:
    root = tmp_path / "case"
    (root / "analysis" / "ir").mkdir(parents=True)
    atomic_json(
        root / "analysis" / "ir" / "receipt.json",
        [
            {
                "index": 0,
                "source": "/scratch/source/client/gui_main.c",
                "exit_code": 1,
                "stderr": "\x1b[1mclient/gui_main.c:21:10: \x1b[0m\x1b[0;1;31mfatal error: \x1b[0m\x1b[1m'gtk/gtk.h' file not found\x1b[0m\n",
            }
        ],
    )
    commands = [{"index": 0, "file": "/scratch/source/client/gui_main.c", "target_path": "client/gui_main.c"}]
    failures = cpp_job.replay_failures(root, "ir", commands)
    assert failures is not None and 0 in failures
    assert "\x1b" not in failures[0]
    assert "header not found in tool-native-cpp: gtk/gtk.h" in failures[0]


def test_n3_epoch3_native_driver_staged_to_scratch_with_4cpu_4g_1800s(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    unit = _make_unit(tmp_path, "ir.projects")
    seen_requests = []

    def _fake_super_execute(_self, req):
        seen_requests.append(req)
        assert (req.scratch_root / "_native_driver.py").is_file()
        return _exec_result(unit.job.run_root, req.scratch_root, exit_code=0)

    monkeypatch.setattr(cpp_job.ContainerExecutor, "execute", _fake_super_execute)

    catalog = load_catalog(ROOT)
    wrapped = cpp_job._NativeCppExecutor(catalog, unit.job.run_root, repository_root=ROOT)
    upgraded_tool = wrapped.catalog.tool("tool-native-cpp")
    assert upgraded_tool.cpus == "4"
    assert upgraded_tool.memory == "4g"
    assert upgraded_tool.timeout_seconds == 1800

    scratch = unit.job.run_root / "scratch-ir"
    scratch.mkdir(parents=True, exist_ok=True)
    wrapped.execute(
        cpp_job.ExecutionRequest(
            tool_id="tool-native-cpp",
            argv=("/opt/appsec/native.py", "ir"),
            target_root=scratch,
            scratch_root=scratch,
        )
    )
    assert len(seen_requests) == 1
    req = seen_requests[0]
    assert list(req.argv) == ["/usr/bin/python3", "/scratch/_native_driver.py", "ir"]
    assert req.memory == "4g"


def test_n4_container_native_ast_runs_clang_once_per_tu_and_hydrates_file_locations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    native_mod = _load_container_native_module()
    scratch = tmp_path / "scratch"
    (scratch / "build").mkdir(parents=True)
    (scratch / "source" / "src").mkdir(parents=True)
    monkeypatch.setattr(native_mod, "ROOT", scratch)
    monkeypatch.setattr(native_mod, "SOURCE", scratch / "source")
    monkeypatch.setattr(native_mod, "BUILD", scratch / "build")
    monkeypatch.setattr(native_mod, "OUT", scratch / "analysis")

    clang_calls: list[list[str]] = []
    ast_tree = {
        "kind": "TranslationUnitDecl",
        "inner": [
            {
                "kind": "FunctionDecl",
                "name": "unselected_first",
                "loc": {"file": "/scratch/source/src/server.c", "line": 10, "col": 5},
                "range": {"begin": {"file": "/scratch/source/src/server.c", "line": 10}, "end": {"line": 12}},
                "inner": [],
            },
            {
                "kind": "FunctionDecl",
                "name": "target_alpha",
                "loc": {"line": 20, "col": 5},
                "range": {"begin": {"line": 20, "col": 1}, "end": {"line": 25, "col": 1}},
                "inner": [],
            },
            {
                "kind": "FunctionDecl",
                "name": "unselected_middle",
                "loc": {"file": "/scratch/source/src/other_inc.h", "line": 3, "col": 1},
                "range": {"begin": {"line": 3}, "end": {"line": 4}},
                "inner": [],
            },
            {
                "kind": "FunctionDecl",
                "name": "target_beta",
                "loc": {"file": "/scratch/source/src/server.c", "line": 40, "col": 5},
                "range": {"begin": {"line": 40}, "end": {"line": 45}},
                "inner": [
                    {
                        "kind": "CallExpr",
                        "range": {"begin": {"line": 42, "col": 9}, "end": {"line": 42, "col": 20}},
                    }
                ],
            },
        ],
    }

    def _fake_subprocess_run(argv, **_kwargs):
        clang_calls.append(list(argv))
        assert "-fno-color-diagnostics" in argv
        assert "-ast-dump-filter" not in " ".join(argv)
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(ast_tree).encode("utf-8"), stderr=b"")

    monkeypatch.setattr(native_mod.subprocess, "run", _fake_subprocess_run)

    commands_path = scratch / "replay-ast.json"
    commands_path.write_text(
        json.dumps([
            {
                "index": 0,
                "directory": str(scratch / "build"),
                "file": "/scratch/source/src/server.c",
                "target_path": "src/server.c",
                "arguments": ["clang-18", "-fdiagnostics-color=always", "-c", "/scratch/source/src/server.c"],
                "ast_filters": ["target_alpha", "target_beta", "missing_gamma"],
            }
        ]),
        encoding="utf-8",
    )

    rc = native_mod.replay("ast")
    assert rc == 0
    assert len(clang_calls) == 1  # Invoked ONCE for the TU, never once per ast_filter!

    out_doc = json.loads((scratch / "analysis" / "ast" / "tu-0000.json").read_text(encoding="utf-8"))
    names = [node["name"] for node in out_doc["inner"]]
    assert names == ["target_alpha", "target_beta"]
    assert out_doc["inner"][0]["loc"]["file"] == "/scratch/source/src/server.c"
    assert out_doc["inner"][0]["range"]["begin"]["file"] == "/scratch/source/src/server.c"
    receipt = json.loads((scratch / "analysis" / "ast" / "receipt.json").read_text(encoding="utf-8"))
    assert len(receipt) == 1 and receipt[0]["exit_code"] == 0


def test_n4_replay_failures_allow_partial_salvages_completed_tus_on_timeout(tmp_path: Path) -> None:
    root = tmp_path / "case"
    out_dir = root / "analysis" / "cfg"
    out_dir.mkdir(parents=True)
    (out_dir / "tu-0000.cfg.txt").write_text("int ok_fn()\n [B1 (ENTRY)]\n [B0 (EXIT)]\n", encoding="utf-8")
    atomic_json(
        out_dir / "receipt.json",
        [
            {
                "index": 0,
                "source": "/scratch/source/src/a.c",
                "exit_code": 0,
                "stderr": "",
                "output_truncated": False,
            }
        ],
    )
    commands = [
        {"index": 0, "file": "/scratch/source/src/a.c", "target_path": "src/a.c"},
        {"index": 1, "file": "/scratch/source/src/b.c", "target_path": "src/b.c"},
    ]
    strict_failures = cpp_job.replay_failures(root, "cfg", commands, allow_partial=False)
    assert strict_failures is None

    partial_failures = cpp_job.replay_failures(root, "cfg", commands, allow_partial=True)
    assert partial_failures is not None
    assert 0 not in partial_failures  # tu-0000 salvaged!
    assert 1 in partial_failures and "timed out before completion" in partial_failures[1]


def test_n5_build_generated_headers_resolve_without_gaps_in_ast_and_ir(tmp_path: Path) -> None:
    unit = _make_unit(tmp_path, "ast.projects")
    case_root = cpp_job._case_root(unit, "unit-1")
    (case_root / "source" / "common").mkdir(parents=True)
    (case_root / "build").mkdir(parents=True)
    c_file = case_root / "source" / "common" / "game.c"
    gen_h = case_root / "build" / "specenum_gen.h"
    c_file.write_text('#include "specenum_gen.h"\nint game_init(void) { return 0; }\n', encoding="utf-8")
    gen_h.write_text("static inline int specenum_helper(int x) { return x + 1; }\n", encoding="utf-8")

    mapping = {
        "project_id": "cpp:.",
        "project_key": "unit-1",
        "root": ".",
        "case_snapshot": unit.job.source_fingerprint,
        "files": [
            {
                "scratch_path": "source/common/game.c",
                "target_path": "common/game.c",
                "sha256": file_sha256(c_file),
            }
        ],
        "build_files": [{"scratch_path": "build/specenum_gen.h", "sha256": file_sha256(gen_h)}],
    }
    cmd = {
        "compile_unit_id": "cu-0",
        "directory": "/scratch/build",
        "file": "/scratch/source/common/game.c",
        "target_path": "common/game.c",
        "arguments": ["clang-18", "-I/scratch/build", "-c", "/scratch/source/common/game.c"],
    }

    fn_gen = SimpleNamespace(path="build/specenum_gen.h", linkage_name="specenum_helper", start_line=1)
    admitted, loc, gap = cpp_job._ir_source(unit, mapping, cmd, fn_gen)
    assert (admitted, loc, gap) == (True, None, None)

    loc_resolver = cpp_job._AstLocations(unit, mapping, cmd)
    resolved = loc_resolver._source("/scratch/build/specenum_gen.h")
    assert resolved is not None
    assert loc_resolver.resolve({"loc": {"file": "/scratch/build/specenum_gen.h", "line": 1, "col": 1}}) == (None, None)


def test_n7_binary_exit_code_2_does_not_emit_contradictory_gap_and_symbol_limit_raised(tmp_path: Path) -> None:
    native_mod = _load_container_native_module()
    assert native_mod.SYMBOL_LINE_LIMIT == 250_000

    unit = _make_unit(tmp_path, "binary.projects")
    case_root = cpp_job._case_root(unit, "unit-1")
    (case_root / "build").mkdir(parents=True)
    elf_file = case_root / "build" / "freeciv-server"
    elf_file.write_bytes(b"\x7fELF" + b"\x00" * 60)

    out_dir = case_root / "analysis" / "binary"
    out_dir.mkdir(parents=True, exist_ok=True)
    records_path = out_dir / "records.json"
    atomic_json(
        records_path,
        [
            {
                "path": "build/freeciv-server",
                "kind": "executable",
                "sha256": file_sha256(elf_file),
                "metadata": "ELF 64-bit",
                "symbols": ["srv_main T"],
                "tools": {"nm": {"exit_code": 0}, "readelf": {"exit_code": 0}},
            },
            {
                "path": "build/meson-private/sanitycheckc_custom.o",
                "kind": "object",
                "sha256": "0" * 64,
                "metadata": "",
                "symbols": [],
                "tools": {"nm": {"exit_code": 1, "stderr": "file format not recognized"}, "readelf": {"exit_code": 1}},
            },
        ],
    )
    exec_file = case_root / "analysis" / "binary" / "exec.json"
    atomic_json(exec_file, {"exit_code": 2})

    cat = {
        "mapping": {
            "project_id": "cpp:.",
            "root": ".",
            "case_snapshot": unit.job.source_fingerprint,
            "files": [],
            "build_files": [],
        },
        "artifact_catalog": cpp_job._artifact(unit.job.run_root, exec_file),
        "link_database": cpp_job._artifact(unit.job.run_root, exec_file),
        "outputs": [
            {
                "path": "build/freeciv-server",
                "sha256": file_sha256(elf_file),
                "kind": "executable",
            }
        ],
        "compile_commands": [],
        "link_commands": [],
    }
    execution = {
        "execution": cpp_job._artifact(unit.job.run_root, exec_file),
        "exit_code": 2,
        "timed_out": False,
        "oom_killed": False,
        "image_id": "img:1",
        "image_digest": "sha256:" + "a" * 64,
        "argv_identity": "argv",
    }
    res = cpp_job._binary_index(unit, "unit-1", cat, execution)
    assert res["gaps"] == []
    assert res["terminal_status"] == "SUCCEEDED"


def test_item8_publish_handoff_does_not_duplicate_earlier_unit_gaps_in_build_outcomes(tmp_path: Path) -> None:
    unit = _make_unit(tmp_path, "acceptance.publish_handoff")
    shard_path = unit.job.run_root / "data" / "indices" / "analysis" / "ir-u1.sqlite"
    shard_sha, _ = IndexBuilder(
        shard_path, name="analysis", fingerprint="1" * 64,
        target_snapshot=unit.job.source_fingerprint, shard_id="ir-u1",
    ).build_or_reuse()
    ir_idx = IndexIdentity(
        "analysis", "appsec-review/retrieval-index/2", shard_sha, "1" * 64,
        shard_path.relative_to(unit.job.run_root).as_posix(),
        {"job": "job_cpp_compiled_analysis"}, ("ir_gap_once",), "ir-u1",
    )

    up_manifest = unit.job.run_root / "data" / "indices" / "manifests" / "upstream.json"
    write_manifest(
        up_manifest,
        run_id=unit.job.run_id,
        target_snapshot=unit.job.source_fingerprint,
        target_root=unit.job.target_root,
        indexes=[],
    )
    ev_handoff = {
        "job_id": "job_evidence_collection",
        "output": {
            "index_manifest": {
                "path": up_manifest.relative_to(unit.job.run_root).as_posix(),
                "sha256": file_sha256(up_manifest),
            }
        },
    }
    unit.job.consumable_handoffs["job_evidence_collection"] = ev_handoff
    unit.job.upstream_handoffs["job_evidence_collection"] = ev_handoff
    unit.job.input_manifest_path = up_manifest
    unit.job.input_manifest_sha256 = file_sha256(up_manifest)

    ir_idx_dict = {
        "name": ir_idx.name,
        "schema": ir_idx.schema,
        "sha256": ir_idx.sha256,
        "fingerprint": ir_idx.fingerprint,
        "relative_path": ir_idx.relative_path,
        "producer": ir_idx.producer,
        "gaps": list(ir_idx.gaps),
        "shard_id": ir_idx.shard_id,
    }
    unit._store.update(
        {
            "plan.accepted_cpp_plan": {"plan": {"project_count": 1}, "terminal_status": "SUCCEEDED", "gaps": []},
            "prepare.projects": {"projects": {"u1": {}}, "terminal_status": "SUCCEEDED", "gaps": []},
            "catalog.projects": {"projects": {"u1": {}}, "terminal_status": "COMPLETED_WITH_GAPS", "gaps": ["catalog_gap_once"]},
            "compiled.projects": {"projects": {"u1": {"terminal_status": "SUCCEEDED", "gaps": []}}, "terminal_status": "SUCCEEDED", "gaps": []},
            "ir.projects": {
                "projects": {
                    "u1": {
                        "terminal_status": "COMPLETED_WITH_GAPS",
                        "checkpointable": False,
                        "gaps": ["ir_gap_once"],
                        "index_identity": ir_idx_dict,
                    }
                },
                "terminal_status": "COMPLETED_WITH_GAPS",
                "gaps": ["ir_gap_once"],
            },
            "ast.projects": {"projects": {"u1": {"terminal_status": "SUCCEEDED", "gaps": []}}, "terminal_status": "SUCCEEDED", "gaps": []},
            "infer.projects": {"projects": {"u1": {"terminal_status": "SUCCEEDED", "gaps": []}}, "terminal_status": "SUCCEEDED", "gaps": []},
            "binary.projects": {"projects": {"u1": {"terminal_status": "SUCCEEDED", "gaps": []}}, "terminal_status": "SUCCEEDED", "gaps": []},
        }
    )

    job_def = build_job(executor_factory=lambda _u: SimpleNamespace())
    publish_unit = next(u for u in job_def.units if u.unit_id == "acceptance.publish_handoff")
    pub_res = publish_unit.handler(unit)
    assert pub_res["gaps"] == []
    assert pub_res["terminal_status"] == "SUCCEEDED"
    summary_doc = json.loads((unit.job.run_root / pub_res["artifact"]["path"]).read_text(encoding="utf-8"))
    assert summary_doc["gaps"] == ["ir_gap_once"]
    assert summary_doc["completion_status"] == "COMPLETED_WITH_GAPS"

    # Execute through UnitExecutor + GapStreamWriter to verify unit results do not re-declare branch gaps!
    unit.job.attempt_root = (
        unit.job.run_root / "jobs" / unit.job.job_id / "default" / unit.job.attempt_id
    )
    gaps_path = unit.job.attempt_root / "gaps.jsonl"
    writer = GapStreamWriter(gaps_path, job_id="job_cpp_compiled_analysis")
    unit.job.record_gap = lambda item, *, unit_id="job.execute", **kw: writer.write(
        item, unit_id=unit_id, code=kw.get("code"),
    )
    mini_units = (
        cpp_job.Unit("plan.accepted_cpp_plan", lambda _u: unit._store["plan.accepted_cpp_plan"]),
        cpp_job.Unit("catalog.projects", lambda _u: unit._store["catalog.projects"]),
        cpp_job.Unit("compiled.projects", lambda _u: unit._store["compiled.projects"]),
        cpp_job.Unit("ir.projects", lambda _u: unit._store["ir.projects"]),
        cpp_job.Unit("ast.projects", lambda _u: unit._store["ast.projects"]),
        cpp_job.Unit("infer.projects", lambda _u: unit._store["infer.projects"]),
        cpp_job.Unit("binary.projects", lambda _u: unit._store["binary.projects"]),
        cpp_job.Unit(
            "acceptance.publish_handoff",
            publish_unit.handler,
            ("plan.accepted_cpp_plan", "catalog.projects", "compiled.projects", "ir.projects", "ast.projects", "infer.projects", "binary.projects"),
        ),
    )
    summary = UnitExecutor(mini_units).execute(unit.job)
    writer.close()
    unit_result_gaps = sorted(
        (u.unit_id, reason)
        for u in mini_units
        for reason in json.loads(
            (unit_step_dir(unit.job.attempt_root, u.unit_id) / "result.json").read_text(encoding="utf-8")
        ).get("gaps", [])
    )
    assert unit_result_gaps == [
        ("catalog.projects", "catalog_gap_once"),
        ("ir.projects", "ir_gap_once"),
    ]
    gap_rows = [json.loads(line) for line in gaps_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert [(g["unit_id"], g["code"], g["reason"]) for g in gap_rows] == [
        ("catalog.projects", "producer_reported_gap", "catalog_gap_once"),
        ("ir.projects", "producer_reported_gap", "ir_gap_once"),
        ("acceptance.publish_handoff", "producer_reported_gap", "ir_gap_once"),
    ]
    assert summary["status"] == "COMPLETED_WITH_GAPS"
