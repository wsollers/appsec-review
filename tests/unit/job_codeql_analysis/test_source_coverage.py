"""Which source files a scope's CodeQL database should hold, and what a missing one means."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from appsec_review.jobs.job_codeql_analysis import source_coverage as mod
from appsec_review.jobs.job_codeql_analysis.planning import SCOPE_SCHEMA, CodeQLScope
from tests.codeql_database_support import write_source_archive


def scope(language: str, *paths: str, root: str = ".") -> CodeQLScope:
    built = language in {"cpp", "go", "java", "csharp"}
    return CodeQLScope(SCOPE_SCHEMA, "scope", language, (language,), "manual" if built else "none", root, tuple(
        {"path": path, "sha256": "b" * 64, "size_bytes": 1} for path in paths),
        "unit" if built else None, None, "e" * 64, built)


def receipt(*rows: dict[str, Any], complete: bool = True, **fields: Any) -> dict[str, Any]:
    return {"recipe": {"configure_commands": [[]], "build_commands": [[]]}, "commands": [
        {"command_id": role, "role": role} for role in ("configure", "build", "test")],
        "capture_provenance": {"complete": complete}, "tool_invocations": list(rows), **fields}


def compiled(*paths: str, command: str = "build", **fields: Any) -> dict[str, Any]:
    return {"parent_command_id": command, "inputs": [{"workspace_path": path} for path in paths], **fields}


def expect(scope_: CodeQLScope, receipt_: dict[str, Any] | None, entries: Any = ()) -> mod.ExpectedFiles:
    return mod.expected_files(scope_, receipt_, lambda _identity: {"entries": list(entries)})


def record(scope_: CodeQLScope, expected: mod.ExpectedFiles, *archived: str) -> dict[str, Any]:
    return mod.database_record(scope_, expected, frozenset(archived), lambda path: not path.startswith("vendored/"))


def test_native_scope_expects_what_the_captured_commands_compiled() -> None:
    entries = [{"file": f"/workspace/{name}", "arguments": ["g++", *options, name]} for name, options in (
        ("a.cpp", ["-c"]), ("b.cpp", ["-c"]), ("probed.cpp", ["-E"]), ("listed.cpp", ["-MM"]),
        ("build/generated.cpp", ["-c"]))] + [{"file": "/usr/src/outside.cpp", "arguments": ["g++", "-c"]}]
    native = scope("cpp", "a.cpp", "a.h", "b.cpp", "probed.cpp", "listed.cpp", "outside.cpp")

    expected = expect(native, receipt(compiled("a.cpp", "probed.cpp"), native_compile_database={"path": "x"}), entries)

    assert expected == mod.ExpectedFiles("captured compile commands", frozenset({"a.cpp", "b.cpp"}), True)


@pytest.mark.parametrize("language", ["cpp", "go", "java", "csharp"])
def test_build_scope_without_a_compile_database_expects_its_compilers_inputs(language: str) -> None:
    built = receipt(
        compiled("one"), compiled("probe", command="configure"), compiled("tested", command="test"),
        compiled("unowned", command="other"), compiled("generated"), complete=False,
        declared_compilations=[compiled("declared", did_work=True), compiled("skipped", did_work=False)])

    expected = expect(scope(language, "one", "probe", "tested", "unowned", "declared", "skipped"), built)

    assert expected == mod.ExpectedFiles(
        "captured compiler inputs", frozenset({"one", "probe", "declared"}), False)


@pytest.mark.parametrize("built", [None, {}, receipt(), receipt(compiled("other.go"))],
                         ids=["no-receipt", "empty-receipt", "no-rows", "other-files"])
def test_scope_without_an_expected_list_is_not_reported_as_checked(built: dict[str, Any] | None) -> None:
    unlisted = scope("go", "main.go", "tool.go")

    value = record(unlisted, expect(unlisted, built), "main.go")

    assert (value["status"], value["basis"], value["scope_files_in_database"]) == ("not_checked", None, 1)
    assert mod.database_gaps(unlisted, value) == [
        "./go: the CodeQL database was not checked for missing source files: no list names the source files it "
        "should hold; 1 of the scope's 2 source files are in it"]


@pytest.mark.parametrize(("language", "kept", "left_out"), [
    ("javascript", ("app.js", "vendor/a.js", "dist/a.js", ".hidden/a.js", "min.js"),
     ("a.min.js", "a-min.js", "node_modules/a/index.js", "web/bower_components/a.js")),
    ("python", ("setup.py", "a.py", "other/build/lib/a.py"),
     ("a.pyi", "build/lib/a.py", "venv/lib/python3/site-packages/a.py")),
    ("ruby", ("a.rb", "vendor/a.rb"), ()),
])
def test_files_the_extractor_skips_by_default_are_counted_but_not_expected(language, kept, left_out) -> None:
    source = scope(language, *kept, *left_out)

    expected = expect(source, None)
    value = record(source, expected, *kept)

    assert expected == mod.ExpectedFiles("accepted source files", frozenset(kept), True, len(left_out))
    assert (value["status"], mod.database_gaps(source, value)) == ("complete", [])


@pytest.mark.parametrize(("language", "compiled_path", "left_out"), [
    ("go", "main.go", "vendor/a/a.go"), ("java", "App.java", "app/package-info.java")])
def test_compiled_files_the_extractor_skips_by_default_are_not_expected(language, compiled_path, left_out) -> None:
    source = scope(language, compiled_path, left_out)
    value = record(source, expect(source, receipt(compiled(compiled_path, left_out))), compiled_path)

    assert (value["status"], value["expected"], value["left_out_by_design"]) == ("complete", 1, 1)
    assert mod.database_gaps(source, value) == []


def test_first_party_sources_the_build_did_not_compile_are_a_separate_gap() -> None:
    native = scope("cpp", "a.cpp", "a.h", "unused.h", "unused.inl", "other_os.cpp", "vendored/a.cpp", "included.cpp")

    value = record(native, expect(native, receipt(compiled("a.cpp"))), "a.cpp", "a.h", "included.cpp")

    assert (value["status"], value["missing"], value["not_compiled_paths"]) == ("complete", 0, ["other_os.cpp"])
    assert mod.database_gaps(native, value) == [
        "./cpp: 1 first-party source files were not seen compiling in the accepted build and are not in the CodeQL "
        "database, so there are no results for them: other_os.cpp"]


def test_gap_names_a_few_missing_files_and_counts_the_rest() -> None:
    source = scope("ruby", *(f"app/{index:02}.rb" for index in range(30)), root="app")

    value = record(source, expect(source, None), "app/00.rb")

    assert (value["status"], value["expected"], value["missing"], len(value["missing_paths"])) == (
        "partial", 30, 29, 20)
    assert mod.database_gaps(source, value) == [
        "app/ruby: the CodeQL database lacks 29 of the 30 source files expected from the accepted source files: "
        "app/01.rb, app/02.rb, app/03.rb, app/04.rb, app/05.rb and 24 more"]


def test_archive_lists_the_workspace_files_only(tmp_path: Path) -> None:
    write_source_archive(tmp_path, ["a b.py", "app/ü.py"])

    assert mod.archived_files(tmp_path) == {"a b.py", "app/ü.py"}


@pytest.mark.skipif(os.name == "nt", reason="creates POSIX links and pipes")
@pytest.mark.parametrize("kind", ["absent", "damaged", "folder", "link", "linked-database", "pipe"])
def test_archive_that_is_not_a_readable_regular_file_holds_nothing(tmp_path: Path, kind: str) -> None:
    good, database = tmp_path / "good", tmp_path / "database"
    good.mkdir()
    write_source_archive(good, ["a.py"])
    if kind == "linked-database":
        database.symlink_to(good, target_is_directory=True)
    else:
        database.mkdir()
    archive = database / "src.zip"
    if kind == "damaged":
        archive.write_bytes((good / "src.zip").read_bytes()[:-30])
    elif kind == "folder":
        archive.mkdir()
    elif kind == "link":
        archive.symlink_to(good / "src.zip")
    elif kind == "pipe":
        os.mkfifo(archive)

    assert mod.archived_files(database) == frozenset()


def test_archive_over_the_bound_is_not_reported_as_checked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    write_source_archive(tmp_path, [f"{index}.py" for index in range(2000)])
    monkeypatch.setattr(mod, "_ARCHIVE_INDEX_BYTES", 70_000)
    source = scope("python", "0.py")

    archived = mod.archived_files(tmp_path)
    value = mod.database_record(source, expect(source, None), archived, lambda _path: True)

    assert archived is None and value["status"] == "not_checked"
    assert mod.database_gaps(source, value) == [
        "./python: the CodeQL database was not checked for missing source files: its source archive is too large "
        "to list"]


def results(*uris: str, query: str = "cpp/diagnostics/successfully-extracted-files") -> dict[str, Any]:
    return {"runs": [{"tool": {"driver": {"notifications": [{"id": query}]}}, "invocations": [
        {"toolExecutionNotifications": [{"descriptor": {"id": query}, "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": uri}}}]} for uri in uris]}]}]}


def test_results_list_files_relative_to_the_scope_root() -> None:
    native = scope("cpp", "app/a b.cpp", "app/c.cpp", "app/unarchived.cpp", root="app")
    archived = frozenset({"app/a b.cpp", "app/c.cpp", "other/d.cpp"})

    value = mod.results_record(native, archived, results("a%20b.cpp"))

    assert (value["status"], value["expected"], value["missing_paths"]) == ("partial", 2, ["app/c.cpp"])


@pytest.mark.parametrize(("archived", "sarif"), [
    (frozenset({"a.cpp"}), results(query="cpp/diagnostics/other")),
    (None, results("a.cpp")), (frozenset(), results("a.cpp")),
], ids=["profile-lists-nothing", "archive-over-the-bound", "archive-holds-none"])
def test_results_that_cannot_be_compared_say_so(archived, sarif) -> None:
    value = mod.results_record(scope("cpp", "a.cpp"), archived, sarif)

    assert value["status"] == "not_checked" and value["reason"]
    assert mod.results_gaps(scope("cpp", "a.cpp"), value) == []
