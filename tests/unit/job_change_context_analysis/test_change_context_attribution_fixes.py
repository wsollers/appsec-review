"""Regression tests for history/attribution file bounds, C/C++ test patterns, extern \"C\" headers, and non-callable files."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.job_change_context_analysis import job, metrics
from appsec_review.jobs.job_change_context_analysis.attribution import callable_span_support, function_spans
from appsec_review.jobs.job_change_context_analysis.sources import identity_hash
from appsec_review.jobs.job_source_history_analysis.sources import GitSource
from .support import (
    HEAD, PARENT, ROOT, T0, artifact, change_entry, context, default_settings, document, eligible_entry,
    handler, write_resolved_config,
)


def _ast_node(
    path: str,
    sha: str,
    ordinal: list[int],
    kind: str,
    start_byte: int,
    end_byte: int,
    start_line: int,
    end_line: int,
    *,
    language: str = "C/C++",
    field: str | None = None,
    has_error: bool = False,
    error: bool = False,
    missing: bool = False,
) -> bytes:
    return json.dumps({
        "identity": f"node:{path}:{ordinal}",
        "path": path,
        "file_sha256": sha,
        "grammar_native_type": kind,
        "field": field,
        "has_error": has_error,
        "error": error,
        "missing": missing,
        "language": language,
        "location": {
            "start_byte": start_byte,
            "end_byte": end_byte,
            "start_line": start_line,
            "end_line": end_line,
            "start_column": 1,
            "end_column": 1,
            "producer_location": {"ordinal_path": ordinal},
        },
    }).encode("utf-8")


def test_toml_history_and_change_context_bounds_and_cpp_test_patterns() -> None:
    cfg = load_config(ROOT / "appsec-review.toml")
    history_cfg = cfg.job("job_source_history_analysis").settings
    change_cfg = cfg.job("job_change_context_analysis").settings

    assert history_cfg["blame_max_files"] == 200
    assert history_cfg["ranking_top_n"] == 200
    assert history_cfg["line_history"]["max_files"] == 200
    assert change_cfg["ownership"]["line_attribution_max_files"] == 200

    settings = default_settings()
    roles = metrics.PathRoles(settings)
    for test_path in (
        "gameserver/src/udp_protocol_test.cpp",
        "gameserver/src/test_udp_protocol.c",
        "gameserver/src/UdpProtocolTests.cxx",
        "net/codec_test.cc",
    ):
        assert roles.role(test_path) == "test"

    tested = metrics.test_churn_facts(
        [change_entry(HEAD, 0, T0, [
            ("gameserver/src/udp_protocol.cpp", 60, 10),
            ("gameserver/src/udp_protocol_test.cpp", 25, 0),
        ])],
        roles,
        [],
        settings,
    )
    assert tested["status"] == "available"
    assert tested["associated_test_churn"] == 25
    assert tested["association_rule_counts"] == {"subject": 1}
    assert tested["untested_production"] is False

    untested = metrics.test_churn_facts(
        [change_entry(HEAD, 0, T0, [("gameserver/src/udp_protocol.cpp", 60, 10)])],
        roles,
        [],
        settings,
    )
    assert untested["untested_production"] is True


def test_function_spans_accepts_dual_mode_extern_c_headers_and_rejects_real_diagnostics(tmp_path: Path) -> None:
    util_src = (
        b"#ifndef UTIL_H\n"
        b"#define UTIL_H\n"
        b"#ifdef __cplusplus\n"
        b"extern \"C\" {\n"
        b"#endif\n"
        b"static inline int util_clamp(int x) { return x; }\n"
        b"#ifdef __cplusplus\n"
        b"}\n"
        b"#endif\n"
        b"#endif\n"
    )
    if_defined_src = (
        b"#pragma once\n"
        b"#if defined(__cplusplus)\n"
        b"extern \"C\" {\n"
        b"#endif\n"
        b"int api_ping(void);\n"
        b"#if defined(__cplusplus)\n"
        b"}\n"
        b"#endif\n"
    )
    unclosed_src = b"#pragma once\n#ifdef FOO\nint broken_guard(void) { return 1; }\n"
    wrong_macro_src = (
        b"#ifdef NOT_CPLUSPLUS\n"
        b"extern \"C\" {\n"
        b"#endif\n"
        b"int api_pong(void);\n"
        b"#ifdef NOT_CPLUSPLUS\n"
        b"}\n"
        b"#endif\n"
    )
    broken_fn_src = (
        b"#ifdef __cplusplus\n"
        b"extern \"C\" {\n"
        b"#endif\n"
        b"int bad(int a { return a; }\n"
        b"#ifdef __cplusplus\n"
        b"}\n"
        b"#endif\n"
    )
    root_only_src = b"int x(void) { return 0; }\n"

    files = {
        "src/util.h": util_src,
        "src/api.h": if_defined_src,
        "src/unclosed.h": unclosed_src,
        "src/wrong_macro.h": wrong_macro_src,
        "src/broken_fn.h": broken_fn_src,
        "src/root_only.h": root_only_src,
    }
    shas: dict[str, str] = {}
    for rel, raw in files.items():
        dest = tmp_path / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)
        shas[rel] = hashlib.sha256(raw).hexdigest()

    u_outer = util_src.index(b"#ifdef __cplusplus\nextern")
    u_link = util_src.index(b"extern \"C\" {")
    u_decl = util_src.index(b"{")
    u_fn = util_src.index(b"static inline int util_clamp")
    u_fn_end = util_src.index(b"\n#ifdef __cplusplus\n}")
    u_name = util_src.index(b"util_clamp")
    u_inner = util_src.rindex(b"#ifdef __cplusplus")
    u_close_brace = util_src.rindex(b"}")
    u_outer_end = util_src.index(b"#endif\n#endif\n") + len(b"#endif")

    a_outer = if_defined_src.index(b"#if defined(__cplusplus)\nextern")
    a_link = if_defined_src.index(b"extern \"C\" {")
    a_decl = if_defined_src.index(b"{")
    a_inner = if_defined_src.rindex(b"#if defined(__cplusplus)")
    a_close_brace = if_defined_src.rindex(b"}")

    w_outer = wrong_macro_src.index(b"#ifdef NOT_CPLUSPLUS\nextern")
    w_link = wrong_macro_src.index(b"extern \"C\" {")
    w_decl = wrong_macro_src.index(b"{")
    w_inner = wrong_macro_src.rindex(b"#ifdef NOT_CPLUSPLUS")
    w_close = wrong_macro_src.rindex(b"}")

    b_outer = broken_fn_src.index(b"#ifdef __cplusplus\nextern")
    b_link = broken_fn_src.index(b"extern \"C\" {")
    b_decl = broken_fn_src.index(b"{")
    b_fn = broken_fn_src.index(b"int bad")
    b_inner = broken_fn_src.rindex(b"#ifdef __cplusplus")
    b_close = broken_fn_src.rindex(b"}")

    records = [
        # Valid #ifndef + #ifdef __cplusplus extern "C" header with inline function
        _ast_node("src/util.h", shas["src/util.h"], [], "translation_unit", 0, len(util_src), 1, 10, has_error=True),
        _ast_node("src/util.h", shas["src/util.h"], [0], "preproc_ifdef", 0, len(util_src), 1, 10, has_error=True),
        _ast_node("src/util.h", shas["src/util.h"], [0, 3], "preproc_ifdef", u_outer, u_outer_end, 3, 9, has_error=True),
        _ast_node("src/util.h", shas["src/util.h"], [0, 3, 2], "linkage_specification", u_link, u_close_brace + 1, 4, 8, has_error=True),
        _ast_node("src/util.h", shas["src/util.h"], [0, 3, 2, 2], "declaration_list", u_decl, u_close_brace + 1, 4, 8, field="body", has_error=True),
        _ast_node("src/util.h", shas["src/util.h"], [0, 3, 2, 2, 2], "function_definition", u_fn, u_fn_end, 6, 6),
        _ast_node("src/util.h", shas["src/util.h"], [0, 3, 2, 2, 2, 2], "function_declarator", u_name, u_name + 17, 6, 6, field="declarator"),
        _ast_node("src/util.h", shas["src/util.h"], [0, 3, 2, 2, 2, 2, 0], "identifier", u_name, u_name + len(b"util_clamp"), 6, 6, field="declarator"),
        _ast_node("src/util.h", shas["src/util.h"], [0, 3, 2, 2, 3], "preproc_ifdef", u_inner, u_inner + len(b"#ifdef __cplusplus"), 7, 7, has_error=True),
        _ast_node("src/util.h", shas["src/util.h"], [0, 3, 2, 2, 3, 2], "#endif", u_close_brace, u_close_brace, 8, 8, missing=True),
        # Valid #pragma once + #if defined(__cplusplus) extern "C" declaration-only header
        _ast_node("src/api.h", shas["src/api.h"], [], "translation_unit", 0, len(if_defined_src), 1, 8, has_error=True),
        _ast_node("src/api.h", shas["src/api.h"], [1], "preproc_if", a_outer, len(if_defined_src), 2, 8, has_error=True),
        _ast_node("src/api.h", shas["src/api.h"], [1, 3], "linkage_specification", a_link, a_close_brace + 1, 3, 7, has_error=True),
        _ast_node("src/api.h", shas["src/api.h"], [1, 3, 2], "declaration_list", a_decl, a_close_brace + 1, 3, 7, field="body", has_error=True),
        _ast_node("src/api.h", shas["src/api.h"], [1, 3, 2, 3], "preproc_if", a_inner, a_close_brace, 6, 7, has_error=True),
        _ast_node("src/api.h", shas["src/api.h"], [1, 3, 2, 3, 3], "#endif", a_close_brace, a_close_brace, 7, 7, missing=True),
        # Unclosed #ifdef outside linkage_specification -> must stay unreliable
        _ast_node("src/unclosed.h", shas["src/unclosed.h"], [], "translation_unit", 0, len(unclosed_src), 1, 3, has_error=True),
        _ast_node("src/unclosed.h", shas["src/unclosed.h"], [1], "preproc_ifdef", 13, len(unclosed_src), 2, 3, has_error=True),
        _ast_node("src/unclosed.h", shas["src/unclosed.h"], [1, 3], "#endif", len(unclosed_src), len(unclosed_src), 3, 3, missing=True),
        # Non-__cplusplus macro around extern "C" -> must stay unreliable
        _ast_node("src/wrong_macro.h", shas["src/wrong_macro.h"], [], "translation_unit", 0, len(wrong_macro_src), 1, 7, has_error=True),
        _ast_node("src/wrong_macro.h", shas["src/wrong_macro.h"], [0], "preproc_ifdef", w_outer, len(wrong_macro_src), 1, 7, has_error=True),
        _ast_node("src/wrong_macro.h", shas["src/wrong_macro.h"], [0, 2], "linkage_specification", w_link, w_close + 1, 2, 6, has_error=True),
        _ast_node("src/wrong_macro.h", shas["src/wrong_macro.h"], [0, 2, 2], "declaration_list", w_decl, w_close + 1, 2, 6, has_error=True),
        _ast_node("src/wrong_macro.h", shas["src/wrong_macro.h"], [0, 2, 2, 3], "preproc_ifdef", w_inner, w_close, 5, 6, has_error=True),
        _ast_node("src/wrong_macro.h", shas["src/wrong_macro.h"], [0, 2, 2, 3, 2], "#endif", w_close, w_close, 6, 6, missing=True),
        # Broken function syntax inside extern "C" -> must stay unreliable
        _ast_node("src/broken_fn.h", shas["src/broken_fn.h"], [], "translation_unit", 0, len(broken_fn_src), 1, 7, has_error=True),
        _ast_node("src/broken_fn.h", shas["src/broken_fn.h"], [0], "preproc_ifdef", b_outer, len(broken_fn_src), 1, 7, has_error=True),
        _ast_node("src/broken_fn.h", shas["src/broken_fn.h"], [0, 2], "linkage_specification", b_link, b_close + 1, 2, 6, has_error=True),
        _ast_node("src/broken_fn.h", shas["src/broken_fn.h"], [0, 2, 2], "declaration_list", b_decl, b_close + 1, 2, 6, has_error=True),
        _ast_node("src/broken_fn.h", shas["src/broken_fn.h"], [0, 2, 2, 2], "function_definition", b_fn, b_inner - 1, 4, 4, has_error=True),
        _ast_node("src/broken_fn.h", shas["src/broken_fn.h"], [0, 2, 2, 2, 1, 1, 2], ")", b_fn + 13, b_fn + 13, 4, 4, missing=True),
        _ast_node("src/broken_fn.h", shas["src/broken_fn.h"], [0, 2, 2, 3], "preproc_ifdef", b_inner, b_close, 5, 6, has_error=True),
        _ast_node("src/broken_fn.h", shas["src/broken_fn.h"], [0, 2, 2, 3, 2], "#endif", b_close, b_close, 6, 6, missing=True),
        # Root has_error=True without diagnostics -> must stay unreliable
        _ast_node("src/root_only.h", shas["src/root_only.h"], [], "translation_unit", 0, len(root_only_src), 1, 1, has_error=True),
    ]

    spans, unreliable = function_spans(records, shas, tmp_path)
    assert sorted(spans) == ["src/api.h", "src/util.h"]
    assert [fn["name"] for fn in spans["src/util.h"]] == ["util_clamp"]
    assert spans["src/api.h"] == []
    assert unreliable == {
        "src/broken_fn.h": "function_parse_diagnostics",
        "src/root_only.h": "function_parse_diagnostics",
        "src/unclosed.h": "function_parse_diagnostics",
        "src/wrong_macro.h": "function_parse_diagnostics",
    }


@pytest.mark.parametrize(
    ("path", "entry", "expected"),
    [
        ("src/main.cpp", {"language": "C++"}, "supported"),
        ("src/util.h", {"language": "C/C++"}, "supported"),
        ("a.py", {}, "supported"),
        ("CMakeLists.txt", {"language": None}, "not_applicable"),
        ("Dockerfile", {"language": None}, "not_applicable"),
        ("db/schema.sql", {"language": None}, "not_applicable"),
        ("infra/main.tf", {"language": "Terraform"}, "not_applicable"),
        ("README.md", {"language": "Markdown"}, "not_applicable"),
        ("config/app.yaml", {"language": "YAML"}, "not_applicable"),
        ("package.json", {"language": "JSON"}, "not_applicable"),
        ("ios/App.swift", {"language": "Swift"}, "unsupported"),
        ("ui/Widget.jsx", {"language": None}, "unsupported"),
        ("include/detail/math.ipp", {"language": None}, "unsupported"),
        ("mac/Bridge.mm", {"language": None}, "unsupported"),
    ],
)
def test_callable_span_support_classification(path: str, entry: dict[str, object], expected: str) -> None:
    assert callable_span_support(path, entry) == expected


def test_attribute_lines_handles_non_callable_files_rank_exclusions_and_unsupported_languages(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    util_src = (
        b"#ifdef __cplusplus\n"
        b"extern \"C\" {\n"
        b"#endif\n"
        b"static inline int util_ok(void) { return 1; }\n"
        b"#ifdef __cplusplus\n"
        b"}\n"
        b"#endif\n"
    )
    cmake_src = b"cmake_minimum_required(VERSION 3.24)\nproject(smoke LANGUAGES CXX)\n"
    docker_src = b"FROM ubuntu:24.04\n"
    vendor_src = b"struct vendored {};\n"
    doc_src = b"# Readme\n"
    tf_src = b"resource \"null_resource\" \"x\" {}\n"
    swift_src = b"func greet() -> Int { return 1 }\n"

    base_files = {
        "src/util.h": util_src,
        "CMakeLists.txt": cmake_src,
        "Dockerfile": docker_src,
        "third_party/nlohmann/json.hpp": vendor_src,
        "README.md": doc_src,
        "infra/main.tf": tf_src,
    }
    unit = context(tmp_path / "clean", "attribute.line_attribution", files=base_files)
    write_resolved_config(unit.job.run_root)

    util_sha = hashlib.sha256(util_src).hexdigest()
    u_link = util_src.index(b"extern \"C\" {")
    u_decl = util_src.index(b"{")
    u_fn = util_src.index(b"static inline int util_ok")
    u_fn_end = util_src.index(b"\n#ifdef __cplusplus\n}")
    u_name = util_src.index(b"util_ok")
    u_inner = util_src.rindex(b"#ifdef __cplusplus")
    u_close = util_src.rindex(b"}")

    shard_bytes = b"\n".join([
        _ast_node("src/util.h", util_sha, [], "translation_unit", 0, len(util_src), 1, 7, has_error=True),
        _ast_node("src/util.h", util_sha, [0], "preproc_ifdef", 0, len(util_src), 1, 7, has_error=True),
        _ast_node("src/util.h", util_sha, [0, 2], "linkage_specification", u_link, u_close + 1, 2, 6, has_error=True),
        _ast_node("src/util.h", util_sha, [0, 2, 2], "declaration_list", u_decl, u_close + 1, 2, 6, field="body", has_error=True),
        _ast_node("src/util.h", util_sha, [0, 2, 2, 2], "function_definition", u_fn, u_fn_end, 4, 4),
        _ast_node("src/util.h", util_sha, [0, 2, 2, 2, 2], "function_declarator", u_name, u_name + 13, 4, 4, field="declarator"),
        _ast_node("src/util.h", util_sha, [0, 2, 2, 2, 2, 0], "identifier", u_name, u_name + len(b"util_ok"), 4, 4, field="declarator"),
        _ast_node("src/util.h", util_sha, [0, 2, 2, 3], "preproc_ifdef", u_inner, u_close, 5, 6, has_error=True),
        _ast_node("src/util.h", util_sha, [0, 2, 2, 3, 2], "#endif", u_close, u_close, 6, 6, missing=True),
    ]) + b"\n"

    shard_ref = artifact(unit, "nodes.jsonl", shard_bytes)
    ts_ref = artifact(unit, "accepted-ts.json", {
        "schema": "appsec-review/tree-sitter-ast/1",
        "target_snapshot": "snapshot",
        "dispositions": [{"scope_id": "s1", "artifact": shard_ref}],
    })
    monkeypatch.setattr(job, "_accepted_handoff", lambda *_a, **_kw: (
        {"outputs": {"acceptance.publish_handoff": {"artifact": ts_ref}}}, "ts-sha",
    ))
    monkeypatch.setattr("appsec_review.runtime.inputs.observe_output", lambda *_a, **_kw: None)

    def _entry(raw: bytes, path: str, language: str | None) -> dict[str, object]:
        item = eligible_entry(raw, path)
        item["language"] = language
        return item

    unit.outputs["load.accepted_history"] = {
        "available": True,
        "eligible": {
            "src/util.h": _entry(util_src, "src/util.h", "C/C++"),
            "CMakeLists.txt": _entry(cmake_src, "CMakeLists.txt", None),
            "Dockerfile": _entry(docker_src, "Dockerfile", None),
            "third_party/nlohmann/json.hpp": _entry(vendor_src, "third_party/nlohmann/json.hpp", "C++"),
            "README.md": _entry(doc_src, "README.md", None),
            "infra/main.tf": _entry(tf_src, "infra/main.tf", None),
        },
        "history_signals": artifact(unit, "hs.json", {
            "files": {
                "third_party/nlohmann/json.hpp": {"churn_lines": 5000, "rank_eligibility": "excluded:vendored"},
                "README.md": {"churn_lines": 200, "rank_eligibility": "excluded:documentation"},
                "infra/main.tf": {"churn_lines": 150, "rank_eligibility": "non_code"},
                "src/util.h": {"churn_lines": 50, "rank_eligibility": "eligible"},
                "CMakeLists.txt": {"churn_lines": 30, "rank_eligibility": "eligible"},
                "Dockerfile": {"churn_lines": 10, "rank_eligibility": "eligible"},
            },
        }),
        "lifetime": artifact(unit, "lt.json", {
            "identities": {"author-0001": identity_hash("dev@example.test")},
            "gaps": [],
        }),
        "git": GitSource("SUCCEEDED", "resolved", ".git", snapshot_commit=HEAD, head_commit=HEAD).as_dict(),
        "source": {"root": "."},
    }

    def _porcelain(raw: bytes) -> SimpleNamespace:
        lines = raw.splitlines()
        out = [f"{HEAD} 1 1 {len(lines)}\nauthor-mail <dev@example.test>\n\t{lines[0].decode()}"]
        for idx, line in enumerate(lines[1:], start=2):
            out.append(f"{PARENT if idx == 4 else HEAD} {idx} {idx}\n\t{line.decode()}")
        return SimpleNamespace(exit_code=0, stdout=("\n".join(out) + "\n").encode("utf-8"), timed_out=False, truncated=False)

    blamed_paths: list[str] = []

    def _run_blame(_label: str, args: tuple[str, ...]) -> SimpleNamespace:
        target = args[-1]
        blamed_paths.append(target)
        return _porcelain({**base_files, "ios/App.swift": swift_src}[target])

    monkeypatch.setattr(job, "GitRunner", lambda *_a, **_kw: SimpleNamespace(run=_run_blame))

    out = handler(unit, executor_factory=lambda _u: SimpleNamespace())(unit)
    assert out["gaps"] == []
    assert out["terminal_status"] == "SUCCEEDED"
    assert out["candidate_count"] == 3
    assert out["attributed_file_count"] == 3
    assert out["function_count"] == 1
    assert blamed_paths == ["src/util.h", "CMakeLists.txt", "Dockerfile"]

    doc = document(unit, out)
    assert doc["unreliable"] == {}
    assert doc["files"]["src/util.h"]["function_mapping"] == "surviving-line"
    assert doc["files"]["src/util.h"]["functions"][0]["name"] == "util_ok"
    assert doc["files"]["CMakeLists.txt"]["function_mapping"] == "not_applicable"
    assert doc["files"]["CMakeLists.txt"]["line_authors"] == {"author-0001": 2}
    assert doc["files"]["Dockerfile"]["function_mapping"] == "not_applicable"

    # Now add a genuinely unsupported callable language (Swift) and verify honest symbol_language_unsupported gap
    unit_swift = context(tmp_path / "swift", "attribute.line_attribution", files={**base_files, "ios/App.swift": swift_src})
    write_resolved_config(unit_swift.job.run_root)
    shard_ref_2 = artifact(unit_swift, "nodes.jsonl", shard_bytes)
    ts_ref_2 = artifact(unit_swift, "accepted-ts.json", {
        "schema": "appsec-review/tree-sitter-ast/1",
        "target_snapshot": "snapshot",
        "dispositions": [{"scope_id": "s1", "artifact": shard_ref_2}],
    })
    monkeypatch.setattr(job, "_accepted_handoff", lambda *_a, **_kw: (
        {"outputs": {"acceptance.publish_handoff": {"artifact": ts_ref_2}}}, "ts-sha",
    ))
    unit_swift.outputs["load.accepted_history"] = {
        "available": True,
        "eligible": {
            "src/util.h": _entry(util_src, "src/util.h", "C/C++"),
            "ios/App.swift": _entry(swift_src, "ios/App.swift", "Swift"),
        },
        "history_signals": artifact(unit_swift, "hs.json", {
            "files": {
                "src/util.h": {"churn_lines": 50, "rank_eligibility": "eligible"},
                "ios/App.swift": {"churn_lines": 40, "rank_eligibility": "eligible"},
            },
        }),
        "lifetime": artifact(unit_swift, "lt.json", {
            "identities": {"author-0001": identity_hash("dev@example.test")},
            "gaps": [],
        }),
        "git": GitSource("SUCCEEDED", "resolved", ".git", snapshot_commit=HEAD, head_commit=HEAD).as_dict(),
        "source": {"root": "."},
    }
    out_swift = handler(unit_swift, executor_factory=lambda _u: SimpleNamespace())(unit_swift)
    assert out_swift["gaps"] == ["symbol_language_unsupported"]
    assert out_swift["terminal_status"] == "PARTIAL"
    doc_swift = document(unit_swift, out_swift)
    assert doc_swift["unreliable"] == {"ios/App.swift": "symbol_language_unsupported"}
    assert doc_swift["files"]["ios/App.swift"]["function_mapping"] == "unreliable"
    assert doc_swift["files"]["ios/App.swift"]["unreliable_reason"] == "symbol_language_unsupported"
