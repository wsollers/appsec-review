"""Compiler flags reach every source file that an accepted build's records name."""

import hashlib
import json

import pytest

from appsec_review.indexing.compile_facts import build_compile_facts, extracted_sources, sources_of
from appsec_review.indexing.products_base import AcceptedShards
from appsec_review.retrieval import EntityKind, EntityRecord, IndexBuilder, LogicalIdentity, SourceLocation
from appsec_review.storage import file_sha256

SNAPSHOT = "target-sha256:" + "a" * 64
PREFIX = "D:\\build\\source"


def _shards(root, paths):
    builder = IndexBuilder(root / "source.sqlite", name="source", shard_id="catalog", target_snapshot=SNAPSHOT,
                           fingerprint="f" * 64)
    for path in paths:
        location = SourceLocation(SNAPSHOT, path, hashlib.sha256(path.encode()).hexdigest(), 0, 1, 1, 1, 1, 1, {},
                                  "exact", 1.0)
        builder.add_entity(EntityRecord(LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": path}),
                                        path, path, "", {}, location))
    shard = {"name": "source", "shard_id": "catalog", "schema_version": "appsec-review/retrieval-index/2",
             "sha256": builder.build(), "fingerprint": "f" * 64, "relative_path": "source.sqlite",
             "producer": {"job": "job_target_catalog", "unit": "publish.source"}, "gaps": []}
    return AcceptedShards(root, [shard], SNAPSHOT)


def _windows_receipt(root, logs):
    folder = root / "database" / "log" / "extractor"
    folder.mkdir(parents=True)
    for number, (command, processed) in enumerate(logs):
        (folder / f"{number}.log").write_text(
            f"[E 0] Current directory: {PREFIX}\\app\r\n[E 0] Command: extractor.exe --mimic {command}\r\n"
            f"[E 0] Processed command line: extractor.exe {processed}\r\n", encoding="utf-8", newline="")
    return {"captured_codeql_database": {"language": "cpp", "run_database_path": "database",
                                         "source_prefix": PREFIX}}


def _by_source(product):
    return {path: fact.result for fact in product.facts for path in sources_of(fact.result)}


def _values(result, kind):
    return [item["safe_value"] for item in result["command_facts"][0]["ordered_tokens"] if item["kind"] == kind]


def test_windows_extractor_logs_give_flags_and_say_which_options_were_not_recorded(tmp_path):
    shards = _shards(tmp_path, ["app/Main.cpp", "app/util.cpp", "app/two words.cpp", "app/never_built.cpp",
                                "app/main.h"])
    translated = (r'--trapfolder "D:\out\trap" --c++17 -DNDEBUG -DAPI_PASSWORD=hunter2 '
                  r'"-ID:\build\source\inc lude" "-IC:\Program Files\sdk"')
    receipt = _windows_receipt(tmp_path, [
        ("@-", translated + r" -- MAIN.CPP"),
        ("@-", translated + r" -- d:\BUILD\source\app\util.cpp"),
        (r'"C:\VC\bin\cl.exe" /c /GS- /guard:cf /O2 /std:c++20 /DAPI_PASSWORD=hunter2 /Fo"D:\out\\" "two words.cpp"',
         translated + r' -- "two words.cpp"'),
        (r'"C:\VC\bin\cl.exe" @D:\out\moc.rsp', translated + r" -- D:\generated\moc.cpp"),
    ])
    product = build_compile_facts(shards, tmp_path, [receipt])

    found = _by_source(product)
    assert set(found) == {"app/Main.cpp", "app/util.cpp", "app/two words.cpp"}
    # Two files compiled alike share one fact.
    assert found["app/Main.cpp"] is found["app/util.cpp"] and len(product.facts) == 2
    shared, native = found["app/Main.cpp"], found["app/two words.cpp"]
    assert (shared["tool"], native["tool"]) == ("<unknown>", "cl.exe")
    assert not shared["native_options_recorded"] and shared["security_flags"] == []
    assert _values(shared, "language_standard") == ["--c++17"]
    assert _values(shared, "include_path") == ["target:inc lude", "<external-path>"]
    assert native["native_options_recorded"] and native["security_flags"] == ["/GS-", "/guard:cf"]
    assert _values(native, "optimization") == ["/O2"]
    assert "hunter2" not in json.dumps([fact.result for fact in product.facts])
    assert product.status == "partial"
    gaps = "\n".join(product.gaps)
    assert "1 of 4 C/C++ source files have no recorded compiler command" in gaps
    assert "were not recorded for 2 compiled source files" in gaps
    assert "1 compiled source file(s) are not in the source catalog" in gaps


def test_linux_compile_records_share_one_set_without_losing_sources(tmp_path):
    paths = [f"src/f{number:04}.c" for number in range(901)]
    shards = _shards(tmp_path, [*paths, "src/traced.c"])
    flags = ["-O2", "-fstack-protector-strong", "-D", "MODE=1", "-I", "../include"]
    native = tmp_path / "native.json"
    native.write_text(json.dumps({"entries": [
        {"file": f"../{path}", "directory": "/workspace/out",
         "arguments": ["/usr/bin/cc", *flags, "-c", f"../{path}", "-o", f"{number}.o"]}
        for number, path in enumerate(paths)]}))
    traced = tmp_path / "traced.json"
    traced.write_text(json.dumps({"rows": [
        {"tool_kind": "compiler", "directory": "/workspace", "argv": ["cc", "-O0", "-c", paths[0]]},
        {"tool_kind": "compiler", "directory": "/workspace", "argv": ["cc", "-O0", "-c", "src/traced.c"]}]}))
    product = build_compile_facts(shards, tmp_path, [{
        key: {"path": path.name, "sha256": file_sha256(path)}
        for key, path in (("native_compile_database", native), ("protected_compile_commands", traced))}])

    found = _by_source(product)
    assert set(found) == {*paths, "src/traced.c"}
    assert len({json.dumps(fact.result["command_facts"]) for fact in product.facts}) == 2
    assert max(len(fact.result["source_inputs"]) for fact in product.facts) <= 500
    assert found[paths[0]]["security_flags"] == ["-fstack-protector-strong"]
    assert _values(found[paths[0]], "include_path") == ["target:include"]
    assert _values(found["src/traced.c"], "optimization") == ["-O0"]
    assert product.gaps == []


@pytest.mark.parametrize("command", ["cl.exe /c main.cpp", "@-"], ids=["full command", "arguments elsewhere"])
@pytest.mark.parametrize("more, known", [
    ("", True), ("[E 0] Compiling\n" * 20_000, True),
    ("[E 0] Compiling\n" * 20_000 + "[E 0] Processed command line: extractor.exe -- other.cpp\n", False), (None, False)],
    ids=["whole", "long", "second command line far below", "cut"])
def test_the_files_of_a_database_are_unknown_if_a_log_has_two_command_lines_or_ends_within_one(tmp_path, command, more, known):
    _windows_receipt(tmp_path, [(command, "-- main.cpp"), (command, "-- util.cpp")])
    log = tmp_path / "database/log/extractor/1.log"
    text = log.read_bytes().decode()
    log.write_bytes((text + more if more is not None else text[:-6]).encode())
    expected = [f"{PREFIX}\\app\\main.cpp"] + ([f"{PREFIX}\\app\\util.cpp"] if command == "@-" else [])
    assert extracted_sources(tmp_path / "database", windows=True) == (expected if known else None)
