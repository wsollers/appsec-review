"""Focused unit tests for job_tree_sitter_ast producer-gap emission and C/C++ extern "C" guard preparation."""

from __future__ import annotations

from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import stat
from typing import Any

import pytest

from appsec_review.container_runtime import ExecutionResult
from appsec_review.interchange import GAP_SCHEMA, GapCode, producer_gap
from appsec_review.jobs.job_tree_sitter_ast import Scope, build_job as build_tree_sitter
from appsec_review.jobs.job_tree_sitter_ast.generated_sources import load_generated_sources
from appsec_review.jobs.job_tree_sitter_ast.normalize import neutralize_cpp_extern_c_guards
from appsec_review.jobs.job_tree_sitter_ast.scope_execution import parse_scope
from appsec_review.storage import file_sha256
from appsec_review.storage.shared import publication_scope_for_owner
from tests.unit.job_tree_sitter_ast.test_generated_sources import (
    SNAPSHOT,
    _owner,
    _seed_language_build,
)
from tests.unit.job_tree_sitter_ast.test_job_and_dagster import (
    _configured_runner,
    _FakeTreeSitterExecutor,
    _seed_upstream_run,
)
from tests.unit.job_tree_sitter_ast.test_scope_execution import _make_unit


def test_load_generated_sources_deduplicates_rolled_up_build_unit_gaps(tmp_path: Path) -> None:
    run = tmp_path / "run"
    blocker = "generated-source execution blocked: cmake missing"
    receipt = {
        "build_unit_id": "build-unit-0001",
        "build_outcome": "failed",
        "artifacts": [],
        "gaps": [
            producer_gap(
                GapCode.PRODUCER_REPORTED_GAP,
                f"build-unit-0001: {blocker}",
                unit_id="execute.build_units",
                scope_id="build-unit-0001",
            ),
            "generated_source_compile_warning",
        ],
    }
    _seed_language_build(
        run,
        receipts=[receipt],
        gaps=[
            f"build-unit-0001: {blocker}",
            blocker,
            "build-unit-0001: generated_source_compile_warning",
            "upstream_build_warning",
        ],
    )
    with publication_scope_for_owner(_owner(run)):
        rows, gaps, _ = load_generated_sources(run, target_snapshot=SNAPSHOT, relevant=True)

    assert rows == []
    assert gaps == [
        {"path": "@generated", "reason": "generated_source_producer_gap: upstream_build_warning"},
        {"path": "build-unit-0001", "reason": f"generated_source_producer_gap: {blocker}"},
        {"path": "build-unit-0001", "reason": "generated_source_producer_gap: generated_source_compile_warning"},
        {"path": "build-unit-0001", "reason": "generated_source_build_unsuccessful"},
    ]


def test_job_outcomes_emit_clean_deduplicated_producer_gaps_without_raw_dicts(tmp_path: Path) -> None:
    from tests.release_support import write_release

    runner = _configured_runner(tmp_path)
    write_release(
        tmp_path / "repo",
        ("job_review_intake", "job_target_catalog", "job_language_build", "job_tree_sitter_ast"),
    )
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    (target / "ios").mkdir(parents=True)
    js_path = target / "src" / "app.js"
    swift_path = target / "ios" / "App.swift"
    js_path.write_text("function check(x) {\n  return x + 1;\n}\n", encoding="utf-8")
    swift_path.write_text("struct App {}\n", encoding="utf-8")

    run_id, run_root, snapshot, upstream = _seed_upstream_run(
        runner,
        target,
        files=[
            {
                "path": "src/app.js",
                "sha256": file_sha256(js_path),
                "size_bytes": js_path.stat().st_size,
                "language": "JavaScript",
            },
            {
                "path": "ios/App.swift",
                "sha256": file_sha256(swift_path),
                "size_bytes": swift_path.stat().st_size,
                "language": "Swift",
            },
        ],
        gaps=[
            {"path": "orphan/node_modules", "reason": "excluded_directory"},
            {"path": "orphan/node_modules", "reason": "excluded_directory"},
        ],
        build_targets=[{"language": "C++", "root": "src"}],
    )
    from dataclasses import replace
    from appsec_review.jobs.job_language_build import build_job as build_language_build
    from appsec_review.runtime.datasets import dataset_contract
    from appsec_review.storage import atomic_json
    from tests.handoff_fixture import write_fixture_handoff
    lb_job = build_language_build()
    blocker = "generated-source execution blocked: build tool unavailable"
    lb_base = "data/jobs/job_language_build/attempts/attempt_0001"
    atomic_json(
        run_root / f"{lb_base}/claim.json",
        {
            "dataset_contract": dataset_contract(
                lb_job.job_id,
                tuple(runner.config.job(lb_job.job_id).steps),
                tuple(replace(d, required=False) for d in lb_job.datasets),
            ),
        },
    )
    lb_doc_path = run_root / f"{lb_base}/steps/acceptance/tasks/publish_handoff/language-build.json"
    atomic_json(
        lb_doc_path,
        {
            "schema": "appsec-review/language-build-handoff/2",
            "source_fingerprint": snapshot,
            "receipts": [
                {
                    "build_unit_id": "build-unit-cmake-root",
                    "build_outcome": "failed",
                    "artifacts": [],
                    "gaps": [f"build-unit-cmake-root: {blocker}"],
                }
            ],
            "gaps": [f"build-unit-cmake-root: {blocker}", blocker],
        },
    )
    lb_doc_ref = {
        "path": lb_doc_path.relative_to(run_root).as_posix(),
        "sha256": file_sha256(lb_doc_path),
        "size_bytes": lb_doc_path.stat().st_size,
    }
    lb_h = write_fixture_handoff(
        run_root,
        run_root / f"{lb_base}/handoff.json",
        {
            "source_fingerprint": snapshot,
            "status": "ACCEPTED",
            "job_id": "job_language_build",
            "outputs": {"acceptance.publish_handoff": {"artifact": lb_doc_ref}},
            "artifacts": [lb_doc_ref],
        },
    )
    lb_sha = file_sha256(lb_h)
    atomic_json(
        run_root / "data/jobs/job_language_build/latest.json",
        {"handoff_path": lb_h.relative_to(run_root).as_posix(), "handoff_sha256": lb_sha},
    )
    upstream["job_language_build"] = lb_sha

    fake_exec = _FakeTreeSitterExecutor()
    ts_job = build_tree_sitter(executor_factory=lambda _u: fake_exec)  # type: ignore[arg-type]
    ts_out = runner.run(
        ts_job,
        run_id=run_id,
        target_root=target,
        source_fingerprint=snapshot,
        upstream_handoffs=upstream,
    )
    assert ts_out["status"]["status"] in {"PARTIAL", "COMPLETED_WITH_GAPS"}

    attempt_dir = run_root / "data/jobs/job_tree_sitter_ast/attempts/attempt_0001"
    outcomes = json.loads((attempt_dir / "outcomes.json").read_text(encoding="utf-8"))
    accepted = json.loads(
        (attempt_dir / "steps/acceptance/tasks/publish_handoff/accepted-tree-sitter-ast.json").read_text(
            encoding="utf-8"
        )
    )

    outcome_gaps = outcomes["gaps"]
    assert outcome_gaps
    assert all(item["schema"] == GAP_SCHEMA for item in outcome_gaps)
    all_reasons = [item["reason"] for item in outcome_gaps]
    assert all(not reason.lstrip().startswith("{") for reason in all_reasons)
    assert all('"scope_id"' not in reason for reason in all_reasons)

    reported = [item for item in outcome_gaps if item["code"] == GapCode.PRODUCER_REPORTED_GAP.value]
    reasons = [item["reason"] for item in reported]
    assert "generated source coverage gaps" not in reasons
    assert "accepted exclusions outside source scopes" not in reasons
    assert len(reasons) == len(set(reasons)), f"Duplicate reported gap reasons in outcomes.json: {reasons}"
    assert f"build-unit-cmake-root: generated_source_producer_gap: {blocker}" in reasons
    assert "orphan/node_modules: excluded_directory" in reasons
    assert any("Swift" in reason for reason in reasons)
    assert accepted["gaps"] == sorted(reasons)


@pytest.mark.parametrize(
    ("open_guard", "close_guard"),
    [
        (
            b'#ifdef __cplusplus\nextern "C" {\n#endif\n',
            b"#ifdef __cplusplus\n}\n#endif\n",
        ),
        (
            b'#if defined(__cplusplus)\r\nextern "C"\r\n{\r\n#endif\r\n',
            b"#if defined (__cplusplus) /* end */\r\n};\r\n#endif // c++\r\n",
        ),
        (
            b'  #  if defined __cplusplus\n  extern /* abi */ "C" {\n  #  endif\n',
            b"  #if (__cplusplus)\n  }\n  #endif\n",
        ),
    ],
)
def test_neutralize_cpp_extern_c_guards_preserves_exact_bytes_lines_and_spans(
    open_guard: bytes,
    close_guard: bytes,
) -> None:
    decl = b"int frame_reset(void *buf, unsigned long n);\nstatic inline int ok(int v) { return v + 1; }\n"
    raw = b"#ifndef UTIL_H\n#define UTIL_H\n\n" + open_guard + b"\n" + decl + b"\n" + close_guard + b"\n#endif\n"
    prepared = neutralize_cpp_extern_c_guards(raw)

    assert prepared != raw
    assert len(prepared) == len(raw)
    assert [idx for idx, b in enumerate(prepared) if b in (0x0A, 0x0D)] == [
        idx for idx, b in enumerate(raw) if b in (0x0A, 0x0D)
    ]
    assert b'extern "C"' not in prepared
    decl_start = raw.index(decl)
    assert prepared.index(decl) == decl_start
    assert prepared[decl_start : decl_start + len(decl)] == decl


def test_neutralize_cpp_extern_c_guards_ignores_strings_comments_and_unmatched_blocks() -> None:
    sample = (
        b'/*\n#ifdef __cplusplus\nextern "C" {\n#endif\n*/\n'
        b'const char *s = "#ifdef __cplusplus\\n}\\n#endif";\n'
        b'const char *r = R"raw(\n#ifdef __cplusplus\nextern "C" {\n#endif\n)raw";\n'
        b"#ifdef __cplusplus\nstruct CppOnly { int x; };\n#endif\n"
        b'#ifdef __cplusplus\nextern "C" {\n#endif\n'
        b"int orphan_decl(void);\n"
    )
    assert neutralize_cpp_extern_c_guards(sample) == sample


class _DualHeaderExecutor:
    def __init__(self, *, image_id: str, asset_lock: dict[str, Any], tamper_digest: bool = False) -> None:
        self.image_id = image_id
        self.asset_lock = asset_lock
        self.tamper_digest = tamper_digest
        self.seen_sources: dict[str, bytes] = {}
        self.seen_modes: dict[str, int] = {}

    def execute(self, request: Any) -> ExecutionResult:
        payload = json.loads((request.scratch_root / "request.json").read_text(encoding="utf-8"))
        now = "2026-10-10T00:00:00+00:00"
        records: list[dict[str, Any]] = []
        for item in payload["files"]:
            staged = request.target_root / item["path"]
            data = staged.read_bytes()
            self.seen_sources[item["path"]] = data
            self.seen_modes[item["path"]] = stat.S_IMODE(staged.stat().st_mode)
            assert hashlib.sha256(data).hexdigest() == item["sha256"]
            has_unbalanced_extern = b'extern "C" {' in data
            decl_token = b"int frame_reset(int x)"
            start = data.index(decl_token)
            end = start + len(decl_token)
            lines = data.splitlines()
            nodes = [
                {
                    "ordinal_path": [],
                    "field": None,
                    "type": "translation_unit",
                    "named": True,
                    "error": False,
                    "missing": False,
                    "extra": False,
                    "has_error": has_unbalanced_extern,
                    "start_byte": 0,
                    "end_byte": len(data),
                    "start_point": [0, 0],
                    "end_point": [len(lines) - 1, len(lines[-1])],
                },
                {
                    "ordinal_path": [0],
                    "field": None,
                    "type": "declaration",
                    "named": True,
                    "error": has_unbalanced_extern,
                    "missing": False,
                    "extra": False,
                    "has_error": has_unbalanced_extern,
                    "start_byte": start,
                    "end_byte": end,
                    "start_point": [data[:start].count(b"\n"), start - data.rfind(b"\n", 0, start) - 1],
                    "end_point": [data[:end].count(b"\n"), end - data.rfind(b"\n", 0, end) - 1],
                },
            ]
            records.append(
                {
                    "kind": "file",
                    "path": item["path"],
                    "status": "SUCCEEDED",
                    "sha256": "0" * 64 if self.tamper_digest else item["sha256"],
                    "bytes": len(data),
                    "grammar": "cpp",
                    "root_has_error": has_unbalanced_extern,
                    "node_count": len(nodes),
                    "truncated": False,
                    "nodes": nodes,
                }
            )
        output = {
            "schema": "appsec-review/tree-sitter-container-output/1",
            "tool": {
                "id": "tool-tree-sitter",
                "version": self.asset_lock["tool_version"],
                "tree_sitter": self.asset_lock["tree_sitter"]["version"],
                "language_pack": self.asset_lock["language_pack"]["version"],
                "normalizer_schema": self.asset_lock["normalizer_schema"],
                "architecture": "x86_64",
            },
            "scope_id": payload["scope_id"],
            "language": payload["language"],
            "records": records,
        }
        (request.scratch_root / "output.json").write_text(json.dumps(output), encoding="utf-8")
        return ExecutionResult(
            "appsec-review/container-execution/1",
            "tool-tree-sitter",
            "tool-tree-sitter:test",
            self.image_id,
            self.image_id,
            "fake",
            (),
            {},
            now,
            now,
            0,
            False,
            False,
            False,
            False,
            "",
            "",
            "",
        )


def test_parse_scope_stages_neutralized_header_and_preserves_original_sha256(tmp_path: Path) -> None:
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    header = (
        b"#ifndef UTIL_H\n#define UTIL_H\n"
        b'#ifdef __cplusplus\nextern "C" {\n#endif\n'
        b"int frame_reset(int x);\n"
        b"#ifdef __cplusplus\n}\n#endif\n"
        b"#endif\n"
    )
    impl = b'#include "util.h"\nint frame_reset(int x) { return x; }\n'
    (target / "src/util.h").write_bytes(header)
    (target / "src/util.c").write_bytes(impl)
    orig_header_sha = file_sha256(target / "src/util.h")
    orig_impl_sha = file_sha256(target / "src/util.c")

    unit, owner, asset_lock, image_id = _make_unit(tmp_path, target)
    scope = Scope(
        "scope-cpp",
        "component:0001",
        "cpp",
        "source:component:0001",
        "cpp",
        "C++",
        (
            {"path": "src/util.h", "sha256": orig_header_sha, "size_bytes": len(header), "language": "C++"},
            {"path": "src/util.c", "sha256": orig_impl_sha, "size_bytes": len(impl), "language": "C++"},
        ),
    )
    fake = _DualHeaderExecutor(image_id=image_id, asset_lock=asset_lock)
    with publication_scope_for_owner(owner):
        result = parse_scope(unit, asdict(scope), lambda _: fake)  # type: ignore[arg-type]

    assert result["terminal_status"] == "SUCCEEDED"
    assert result["gaps"] == []
    assert result["counts"]["diagnostic_count"] == 0
    assert (target / "src/util.h").read_bytes() == header
    assert b'extern "C"' not in fake.seen_sources["src/util.h"]
    assert fake.seen_sources["src/util.c"] == impl
    assert fake.seen_modes["src/util.h"] == 0o444

    shard_path = unit.job.run_root / result["artifact"]["path"]
    nodes = [json.loads(line) for line in shard_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    header_nodes = [n for n in nodes if n["path"] == "src/util.h"]
    assert header_nodes
    for node in header_nodes:
        assert node["file_sha256"] == orig_header_sha
        assert node["location"]["file_sha256"] == orig_header_sha
    decl_node = next(n for n in header_nodes if n["grammar_native_type"] == "declaration")
    loc = decl_node["location"]
    assert header[loc["start_byte"] : loc["end_byte"]] == b"int frame_reset(int x)"
    assert loc["start_line"] == 6

    unit_bad, owner_bad, _, _ = _make_unit(tmp_path / "tamper", target)
    tampered = _DualHeaderExecutor(image_id=image_id, asset_lock=asset_lock, tamper_digest=True)
    with publication_scope_for_owner(owner_bad), pytest.raises(
        ValueError, match="does not match prepared input"
    ):
        parse_scope(unit_bad, asdict(scope), lambda _: tampered)  # type: ignore[arg-type]
