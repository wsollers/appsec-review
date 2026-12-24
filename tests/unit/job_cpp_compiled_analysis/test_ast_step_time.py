"""The syntax tree step reads Clang's dump without decoding all of it, and its time limit follows the unit count."""
from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from appsec_review.jobs.job_cpp_compiled_analysis import job as cpp_job
from tests.unit.job_cpp_compiled_analysis.test_epoch2_defects import _load_container_native_module
from tests.unit.job_cpp_compiled_analysis.test_job_pipeline import _exec_result, _make_unit


class _SmallReads(io.BytesIO):
    """Hands out a few bytes at a time, so every search crosses a block boundary."""

    def read(self, size=-1):
        return super().read(7 if size is None or size < 0 else min(size, 7))


def _function(name: str, line: int, *, file: str | None = None, included_from: str | None = None, **more) -> dict:
    loc = {"offset": line, **({"file": file} if file else {}), "line": line, "col": 1, "tokLen": 1,
           **({"includedFrom": {"file": included_from}} if included_from else {})}
    return {"id": f"0x{line:x}", "kind": "FunctionDecl", "loc": loc,
            "range": {"begin": {"line": line, "col": 1}, "end": {"line": line + 1, "col": 1}},
            "name": name, "mangledName": f"_Z{name}v", "type": {"qualType": "void ()"}, **more,
            "inner": [{"id": "0xbb", "kind": "CompoundStmt", "range": {"begin": {"col": 9}, "end": {"col": 12}}}]}


def _namespace(name: str, line: int, members: list[dict], **loc) -> dict:
    return {"id": f"0xa{line:x}", "kind": "NamespaceDecl", "loc": {"line": line, "col": 1, **loc},
            "range": {"begin": {"line": line, "col": 1}, "end": {"line": line + 9, "col": 1}},
            "name": name, "inner": members}


def _dump(*declarations: dict) -> bytes:
    return (json.dumps({"id": "0x1", "kind": "TranslationUnitDecl", "loc": {}, "range": {"begin": {}, "end": {}},
                        "inner": list(declarations)}, indent=2) + "\n").encode()


DECLARATIONS = {
    "file named by a skipped declaration": [
        _function("skipped", 3, file="/target/shared.h", included_from="/target/a.cpp"),
        _function("wanted", 8),
    ],
    "including file is not the location": [
        _function("skipped", 3, file="/target/shared.h"),
        _function("other", 5, included_from="/target/a.cpp"),
        _function("wanted", 8),
    ],
    "nested namespaces": [
        _namespace("outer", 2, [
            _function("skipped", 4, file="/target/inner.h"),
            _namespace("inner", 6, [_function("wanted", 7, file="/target/deep.h"), _function("skipped", 9, file="/target/late.h")]),
            _namespace("empty", 12, [_function("skipped", 13)]),
        ], file="/target/outer.h"),
        _function("wanted", 20),
    ],
    "text that looks like structure": [
        _function("skipped", 3, file='/target/a "file": "b.h', value='\n    }\n  "inner": ['),
        _function("wanted", 8, value='"name": "skipped"'),
    ],
}


@pytest.mark.parametrize("stream_type", [io.BytesIO, _SmallReads], ids=["whole", "small-reads"])
@pytest.mark.parametrize("case", sorted(DECLARATIONS))
def test_reading_the_dump_as_text_keeps_what_full_decoding_keeps(case: str, stream_type) -> None:
    native = _load_container_native_module()
    dump = _dump(*DECLARATIONS[case])
    for filters, linkages in ((["wanted"], []), (["wanted"], ["_Zwantedv"]), (["absent"], [])):
        expected = native._filter_ast_json(dump, filters, linkages)
        assert native._stream_filter_ast_stream(stream_type(dump), filters, linkages) == expected
        assert (b"/target/" in expected[0]) == (filters == ["wanted"])


def test_a_declaration_with_another_layout_is_decoded_as_a_whole() -> None:
    native = _load_container_native_module()
    plain = _dump(
        _function("skipped", 2, file="/target/first.h"),
        _namespace("outer", 3, [_function("wanted", 4, file="/target/deep.h"), _function("skipped", 5)]),
        _function("wanted", 14),
    )
    first = plain.index(b'        {\n          "id": "0x5"')
    unusual = plain[:first] + b"  " + plain[first:]
    assert json.loads(unusual) == json.loads(plain)

    expected = native._filter_ast_json(plain, ["wanted"])
    assert native._stream_filter_ast_stream(io.BytesIO(unusual), ["wanted"]) == expected
    assert len(json.loads(expected[0])["inner"]) == 2


def test_a_dump_cut_off_in_a_declaration_keeps_the_ones_before_it() -> None:
    native = _load_container_native_module()
    dump = _dump(_function("wanted", 3, file="/target/a.h"), _namespace("late", 9, [_function("wanted", 10)]))
    for end in (dump.index(b'"late"'), dump.rindex(b'"mangledName"'), dump.rindex(b"CompoundStmt")):
        text, truncated = native._stream_filter_ast_stream(io.BytesIO(dump[:end]), ["wanted"])
        assert [node["id"] for node in json.loads(text)["inner"]] == ["0x3"] and not truncated


def test_only_the_syntax_tree_limit_grows_with_the_units_and_it_stops_growing(tmp_path: Path, monkeypatch) -> None:
    unit = _make_unit(tmp_path, "ast.projects")
    limits: list[int] = []

    def execute(executor, request):
        limits.append(executor.catalog.tool("tool-native-cpp").timeout_seconds)
        return _exec_result(unit.job.run_root, request.scratch_root, exit_code=0)

    monkeypatch.setattr(cpp_job.ContainerExecutor, "execute", execute)
    monkeypatch.setattr(cpp_job, "_tu_replay_cache_key", lambda *_, **__: None)
    (cpp_job._case_root(unit, "case") / "analysis").mkdir(parents=True)

    def limit(mode: str, count: int) -> int:
        rows = [{"file": f"/scratch/source/{index}.cpp"} for index in range(count)]
        cpp_job._run_replay_with_dedup(unit, "case", {"mapping": {}}, rows, mode, write_subset_file=False)
        return limits[-1]

    small, medium, large, huge = (limit("ast", count) for count in (3, 178, 351, 20_000))
    assert small < medium < large <= huge < 3 * 3600
    assert limit("ast", 40_000) == huge
    assert limit("ir", 20_000) == limit("cfg", 20_000) == small

    catalog = cpp_job._NativeCppExecutor(
        cpp_job.load_catalog(unit.job.repository_root), unit.job.run_root,
        repository_root=unit.job.repository_root).catalog
    assert catalog.admission_timeout_seconds > huge
