"""Unit tests for git blame/diff parsing and Tree-sitter callable span extraction."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from appsec_review.jobs.job_change_context_analysis.attribution import (
    function_spans,
    innermost_function,
    parse_blame_commits,
    parse_blame_lines,
    parse_old_hunks,
)
from .support import HEAD, PARENT


def _node(
    path: str,
    sha: str,
    ordinal: list[int],
    kind: str,
    start_byte: int,
    end_byte: int,
    start_line: int,
    end_line: int,
    *,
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
        "language": "C",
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


def test_parse_blame_lines_commits_and_old_hunks() -> None:
    with pytest.raises(ValueError, match="blame line precedes its header"):
        parse_blame_lines(b"\torphan line\n")

    sha256_commit = "d" * 64
    porcelain = (
        b"author-mail <ignored@before.header>\n"
        + f"{HEAD} 1 1 2\n".encode()
        + b"author-mail <Alice@Example.TEST>\n"
        + b"summary initial\n"
        + b"\tline one\n"
        + f"{HEAD} 2 2\n".encode()
        + b"\tline two\n"
        + f"{sha256_commit} 3 3 1\n".encode()
        + b"\tline three\n"
    )
    assert parse_blame_lines(porcelain) == [
        (HEAD, "alice@example.test"),
        (HEAD, "alice@example.test"),
        (sha256_commit, ""),
    ]
    assert parse_blame_commits(porcelain) == [HEAD, HEAD, sha256_commit]

    diff = (
        b"diff --git a/a.py b/a.py\n"
        b"@@ -0,0 +1,4 @@\n"
        b"@@ -7 +7,2 @@ context\n"
        b"@@ -12,3 +13,0 @@\n"
    )
    assert parse_old_hunks(diff) == [(7, 1), (12, 3)]


def test_function_spans_extracts_named_and_nested_declarator_callables(tmp_path: Path) -> None:
    c_src = b"int *parse_req(void) {\n  return 0;\n}\nvoid (****deep)(void) {}\nvoid () {}\n"
    py_src = b"def \xff\xff():\n    pass\n"
    err_src = b"def broken():\n"
    (tmp_path / "a.c").write_bytes(c_src)
    (tmp_path / "b.py").write_bytes(py_src)
    (tmp_path / "err.py").write_bytes(err_src)
    c_sha = hashlib.sha256(c_src).hexdigest()
    py_sha = hashlib.sha256(py_src).hexdigest()
    err_sha = hashlib.sha256(err_src).hexdigest()

    name_start = c_src.index(b"parse_req")
    name_end = name_start + len(b"parse_req")

    records = [
        b"   ",
        _node("unwanted.py", "f" * 64, [], "module", 0, 1, 1, 1),
        _node("a.c", c_sha, [], "translation_unit", 0, len(c_src), 1, 5),
        _node("a.c", c_sha, [0], "function_definition", 0, 36, 1, 3),
        _node("a.c", c_sha, [0, 0], "pointer_declarator", 4, 20, 1, 1, field="declarator"),
        _node("a.c", c_sha, [0, 0, 0], "function_declarator", 5, 20, 1, 1, field="declarator"),
        _node("a.c", c_sha, [0, 0, 0, 0], "identifier", name_start, name_end, 1, 1, field="declarator"),
        _node("a.c", c_sha, [1], "function_definition", 37, 61, 4, 4),
        _node("a.c", c_sha, [1, 0], "p1", 42, 58, 4, 4, field="declarator"),
        _node("a.c", c_sha, [1, 0, 0], "p2", 43, 58, 4, 4, field="declarator"),
        _node("a.c", c_sha, [1, 0, 0, 0], "p3", 44, 58, 4, 4, field="declarator"),
        _node("a.c", c_sha, [1, 0, 0, 0, 0], "p4", 45, 58, 4, 4, field="declarator"),
        _node("a.c", c_sha, [2], "function_definition", 62, len(c_src), 5, 5),
        _node("b.py", py_sha, [], "module", 0, len(py_src), 1, 2),
        _node("b.py", py_sha, [0], "function_definition", 0, len(py_src), 1, 2),
        _node("b.py", py_sha, [0, 0], "identifier", 4, 6, 1, 1, field="name"),
        _node("err.py", err_sha, [], "module", 0, len(err_src), 1, 1),
        _node("err.py", err_sha, [0], "function_definition", 0, len(err_src), 1, 1, missing=True),
    ]
    spans, unreliable = function_spans(
        records,
        {
            "a.c": c_sha,
            "b.py": py_sha,
            "err.py": err_sha,
            "missing.py": PARENT + "0" * 24,
        },
        tmp_path,
    )
    assert unreliable == {
        "err.py": "function_parse_diagnostics",
        "missing.py": "function_spans_unavailable",
    }
    assert [fn["name"] for fn in spans["a.c"]] == ["parse_req", None, None]
    assert [fn["name"] for fn in spans["b.py"]] == [None]

    with pytest.raises(ValueError, match="Tree-sitter node hash does not match"):
        function_spans([_node("a.c", "0" * 64, [], "translation_unit", 0, 1, 1, 1)], {"a.c": c_sha}, tmp_path)


def test_innermost_function_selects_narrowest_enclosing_span() -> None:
    outer = {"name": "outer", "start_line": 1, "end_line": 20}
    inner = {"name": "inner", "start_line": 5, "end_line": 10}
    later = {"name": "later", "start_line": 12, "end_line": 18}
    assert innermost_function([outer, inner, later], 7) == inner
    assert innermost_function([inner, outer, later], 7) == inner
    assert innermost_function([outer, inner, later], 2) == outer
    assert innermost_function([outer, inner, later], 30) is None


def test_function_spans_streaming_equivalence_and_leaf_invariants(tmp_path: Path) -> None:
    c_src = (
        b"static char **resolve_host(int port) {\n  return 0;\n}\n"
        b"int helper_fn(void) { return 1; }\n"
    )
    ok_py = b"def run_check(x):\n    return x + 1\n"
    leaf_err_src = b"int broken(void) { return ; }\n"
    (tmp_path / "net.c").write_bytes(c_src)
    (tmp_path / "check.py").write_bytes(ok_py)
    (tmp_path / "leaf_err.c").write_bytes(leaf_err_src)
    c_sha = hashlib.sha256(c_src).hexdigest()
    py_sha = hashlib.sha256(ok_py).hexdigest()
    leaf_err_sha = hashlib.sha256(leaf_err_src).hexdigest()

    host_start = c_src.index(b"resolve_host")
    host_end = host_start + len(b"resolve_host")
    helper_start = c_src.index(b"helper_fn")
    helper_end = helper_start + len(b"helper_fn")
    py_start = ok_py.index(b"run_check")
    py_end = py_start + len(b"run_check")

    raw_records = [
        # Unwanted records (both unescaped and backslash-escaped strings) skipped during streaming
        _node("other/unwanted.c", "a" * 64, [], "translation_unit", 0, 10, 1, 1),
        json.dumps({
            "identity": "node:escaped",
            "path": "other/escaped.c",
            "file_sha256": "b" * 64,
            "grammar_native_type": "string_literal",
            "field": None,
            "syntax": {"written_name": "hello\"world"},
            "location": {
                "start_byte": 0, "end_byte": 5, "start_line": 1, "end_line": 1,
                "producer_location": {"ordinal_path": [0]},
            },
        }).encode("utf-8"),
        # net.c: nested C declarator chain function_definition -> pointer_declarator -> pointer_declarator -> function_declarator -> identifier
        _node("net.c", c_sha, [], "translation_unit", 0, len(c_src), 1, 4),
        _node("net.c", c_sha, [0], "function_definition", 0, 52, 1, 3),
        _node("net.c", c_sha, [0, 0], "storage_class_specifier", 0, 6, 1, 1),
        _node("net.c", c_sha, [0, 1], "primitive_type", 7, 11, 1, 1, field="type"),
        _node("net.c", c_sha, [0, 2], "pointer_declarator", 12, 36, 1, 1, field="declarator"),
        _node("net.c", c_sha, [0, 2, 0], "pointer_declarator", 13, 36, 1, 1, field="declarator"),
        _node("net.c", c_sha, [0, 2, 0, 0], "function_declarator", 14, 36, 1, 1, field="declarator"),
        _node("net.c", c_sha, [0, 2, 0, 0, 0], "identifier", host_start, host_end, 1, 1, field="declarator"),
        # Non-relevant statement/expression leaf nodes inside net.c
        *[_node("net.c", c_sha, [0, 3, idx], "expression_statement", 39, 50, 2, 2) for idx in range(25)],
        _node("net.c", c_sha, [1], "function_definition", 53, len(c_src), 4, 4),
        _node("net.c", c_sha, [1, 0], "function_declarator", 57, 72, 4, 4, field="declarator"),
        _node("net.c", c_sha, [1, 0, 0], "identifier", helper_start, helper_end, 4, 4, field="declarator"),
        # check.py delivered with JSON unicode escape in path ("\u0063heck.py" -> "check.py") and field == "name"
        json.dumps({
            "identity": "node:check:root",
            "path": "check.py",
            "file_sha256": py_sha,
            "grammar_native_type": "module",
            "field": None,
            "has_error": False,
            "error": False,
            "missing": False,
            "language": "Python",
            "location": {
                "start_byte": 0, "end_byte": len(ok_py), "start_line": 1, "end_line": 2,
                "producer_location": {"ordinal_path": []},
            },
        }).encode("utf-8").replace(b'"check.py"', b'"\\u0063heck.py"'),
        _node("check.py", py_sha, [0], "function_definition", 0, len(ok_py), 1, 2),
        _node("check.py", py_sha, [0, 0], "identifier", py_start, py_end, 1, 1, field="name"),
        # leaf_err.c: root and function_definition are clean, but a deep non-function leaf has error=True
        _node("leaf_err.c", leaf_err_sha, [], "translation_unit", 0, len(leaf_err_src), 1, 1),
        _node("leaf_err.c", leaf_err_sha, [0], "function_definition", 0, len(leaf_err_src), 1, 1),
        _node("leaf_err.c", leaf_err_sha, [0, 2, 4, 1], "ERROR", 25, 26, 1, 1, error=True),
    ]

    consumed = 0

    def stream():
        nonlocal consumed
        for row in raw_records:
            consumed += 1
            yield row

    wanted = {"net.c": c_sha, "check.py": py_sha, "leaf_err.c": leaf_err_sha}
    spans_stream, unreliable_stream = function_spans(stream(), wanted, tmp_path)
    spans_list, unreliable_list = function_spans(list(raw_records), wanted, tmp_path)

    assert consumed == len(raw_records)
    assert (spans_stream, unreliable_stream) == (spans_list, unreliable_list)
    assert [fn["name"] for fn in spans_stream["net.c"]] == ["resolve_host", "helper_fn"]
    assert [fn["name"] for fn in spans_stream["check.py"]] == ["run_check"]
    assert unreliable_stream == {"leaf_err.c": "function_parse_diagnostics"}
    assert "leaf_err.c" not in spans_stream

    # Non-function leaf node with mismatched file_sha256 still raises ValueError
    bad_leaf_stream = (
        row for row in (
            _node("net.c", c_sha, [], "translation_unit", 0, len(c_src), 1, 4),
            _node("net.c", "0" * 64, [0, 3, 99], "number_literal", 46, 47, 2, 2),
        )
    )
    with pytest.raises(ValueError, match="Tree-sitter node hash does not match the accepted file"):
        function_spans(bad_leaf_stream, {"net.c": c_sha}, tmp_path)
