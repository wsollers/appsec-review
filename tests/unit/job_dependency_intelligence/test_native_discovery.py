from __future__ import annotations

from dataclasses import replace
import hashlib

import pytest

from appsec_review.jobs.job_dependency_intelligence.discovery import discover_native_dependencies
from appsec_review.jobs.job_dependency_intelligence.native import parse_native_candidates
from appsec_review.jobs.job_dependency_intelligence.native_sbom_contracts import (
    DISCOVERY_COUNTERS, GAP_KINDS, NativeBounds, NativeInputIntegrityError,
    candidate_identity, evidence_identity,
)
from appsec_review.jobs.job_dependency_intelligence.resolution import normalize_dependencies
from appsec_review.storage import canonical_json


BOUNDS = NativeBounds(candidate_limit=100, command_token_limit=100, file_limit=100,
                      bytes_per_file=10000, source_bytes_limit=100000, root_limit=100,
                      evidence_limit=1000, evidence_per_candidate=100, field_bytes=4096,
                      path_chars=512)
REF = {"path": "data/partition.json", "sha256": "a" * 64, "size_bytes": 100}


def catalog(contents, *, domain="target", root_id="target"):
    data = {path: value.encode() if isinstance(value, str) else value
            for path, value in contents.items()}
    records = [{"domain": domain, "root_id": root_id, "path": path,
                "sha256": hashlib.sha256(value).hexdigest(), "size_bytes": len(value),
                "upstream": dict(REF), "backing": None}
               for path, value in data.items()]
    calls = []

    def read(record, limit):
        calls.append((record["path"], limit))
        value = data[record["path"]]
        if domain == "workspace":
            record["backing"] = {"path": "data/backings/" + record["sha256"],
                                 "sha256": record["sha256"], "size_bytes": len(value)}
        return value[:limit]
    return records, read, calls


def command(argv, **kwargs):
    return {"root_id": "target", "directory": ".", "argv": argv,
            "argv_sha256": hashlib.sha256(canonical_json(argv)).hexdigest(),
            "command_id": "cmd-1",
            "path_mappings": {"/target": "."},
            "evidence_source": {"artifact": dict(REF), "json_pointer": "/rows/0"}, **kwargs}


def artifact(path="out/libfoo.so.1.2.3", **kwargs):
    return {"root_id": "target", "path": path, "sha256": "b" * 64,
            "evidence_source": {"artifact": dict(REF), "json_pointer": "/artifacts/0"},
            **kwargs}


def discover(contents=None, *, invocations=(), artifacts=(), bounds=BOUNDS):
    files, read, calls = catalog(contents or {})
    result = discover_native_dependencies(source_fingerprint="snapshot-1", files=files,
                                         invocations=invocations, artifacts=artifacts,
                                         read_file=read, bounds=bounds)
    assert set(result["metrics"]) == set(DISCOVERY_COUNTERS)
    assert all(type(count) is int and count >= 0 for count in result["metrics"].values())
    assert all(gap["kind"] in GAP_KINDS for gap in result["gaps"])
    assert all(evidence_identity(item) == item["evidence_id"] for item in result["evidence"])
    known = {item["evidence_id"] for item in result["evidence"]}
    assert all(set(item["evidence_ids"]) <= known for item in result["candidates"])
    return result, calls


def named(result, name):
    return next(candidate for candidate in result["candidates"] if candidate["native_name"] == name)


def kinds(result):
    return {gap["kind"] for gap in result["gaps"]}


def test_buildless_known_header_has_exact_utf8_crlf_evidence_and_scoped_license():
    contents = {
        "LICENSE": "repository license only\n",
        "misc/zlib/LICENSE": "dependency license\n",
        "misc/zlib/zlib.h": '// café\r\n#define ZLIB_VERSION "1.3.1"\r\n',
        "misc/zlib/README": "Package: zlib\r\nVersion: 1.3.1\r\n",
    }
    result, calls = discover(contents)
    candidate = named(result, "zlib")
    assert candidate["package_root"] == "misc/zlib"
    assert candidate["identity"]["status"] == candidate["release"]["status"] == "corroborated"
    assert candidate["release"]["value"] == "1.3.1"
    assert result["metrics"]["commands_available"] == 0
    assert result["metrics"]["read_files"] == len(contents) == len(calls)
    evidence = next(item for item in result["evidence"] if item["kind"] == "macro_version")
    selector = evidence["selector"]
    raw = contents[evidence["path"]].encode()
    assert selector == {"start_byte": len("// café\r\n".encode()), "end_byte": len(raw),
                        "start_line": 2, "end_line": 2}
    assert raw[selector["start_byte"]:selector["end_byte"]].decode() == evidence["value"]
    linked_paths = {item["path"] for item in result["evidence"]
                    if item["evidence_id"] in candidate["evidence_ids"]}
    assert "misc/zlib/LICENSE" in linked_paths
    assert "LICENSE" not in linked_paths


@pytest.mark.parametrize("release", [
    '#define ZLIB_VERSION /* literal */ "1.3.1" // release\r\n',
    '/* prefix */ #define ZLIB_VERSION "1.3.1" /* tail */\r\n',
], ids=["inline", "prefix"])
def test_comment_masking_keeps_original_header_bytes_and_physical_lines(release):
    prefix = '// café\u2028still one line\r\n/* history\r\n#define ZLIB_VERSION "0.1"\r\n*/\r\n'
    raw = (prefix + release).encode()
    result, _ = discover({"vendor/zlib/zlib.h": raw})
    candidate = named(result, "zlib")
    assert candidate["release"]["status"] == "corroborated"
    assert candidate["release"]["value"] == "1.3.1"
    evidence = next(item for item in result["evidence"] if item["kind"] == "macro_version")
    assert evidence["value"] == release
    assert evidence["sha256"] == hashlib.sha256(raw).hexdigest()
    assert evidence["selector"] == {
        "start_byte": len(prefix.encode()), "end_byte": len(raw), "start_line": 5, "end_line": 5,
    }


def test_comment_masking_keeps_original_tuple_span_including_intervening_comments():
    text = ('#define FOO_VERSION_MAJOR /* major */ 1\r\n'
            '/* history\r\n#define FOO_VERSION_MAJOR 9\r\n*/\r\n'
            '#define FOO_VERSION_MINOR 2\r\n#define FOO_VERSION_PATCH 3 /* patch */\r\n')
    result, _ = discover({"vendor/foo/foo.h": text})
    assert named(result, "foo")["release"]["value"] == "1.2.3"
    evidence = next(item for item in result["evidence"] if item["kind"] == "macro_version_tuple")
    assert evidence["value"] == text
    assert evidence["selector"] == {
        "start_byte": 0, "end_byte": len(text.encode()), "start_line": 1, "end_line": 6,
    }


@pytest.mark.parametrize(("macro", "value", "name", "version"), [
    ("ZLIB_VERSION", '"1.3"', "zlib", "1.3"),
    ("SQLITE_VERSION", '"3.45.0"', "sqlite", "3.45.0"),
    ("OPENSSL_VERSION_STR", '"3.3.1"', "openssl", "3.3.1"),
    ("OPENSSL_VERSION_TEXT", '"OpenSSL 3.3.1 4 Jun 2024"', "openssl", "3.3.1"),
    ("PNG_LIBPNG_VER_STRING", '"1.6.43"', "libpng", "1.6.43"),
    ("BOOST_VERSION", "108600", "boost", "1.86.0"),
    ("BOOST_LIB_VERSION", '"1_86"', "boost", "1.86.0"),
    ("BOOST_LIB_VERSION", '"1_85_1"', "boost", "1.85.1"),
])
def test_literal_known_and_packed_macros(macro, value, name, version):
    result, _ = discover({"unusual/pkg/version.hpp": f"#define {macro} {value}\n"})
    assert named(result, name)["release"] == {
        "value": version, "status": "corroborated",
        "evidence_ids": named(result, name)["release"]["evidence_ids"], "alternatives": []}


def test_generic_macros_require_independent_associated_declaration():
    header = '#define FOO_VERSION "2.4.6"\n'
    result, _ = discover({"strange/foo/version.h": header})
    assert named(result, "foo")["identity"]["status"] == "inferred"
    assert named(result, "foo")["release"]["status"] == "inferred"
    result, _ = discover({
        "strange/foo/include/version.h": header,
        "strange/foo/README": "Package: foo\nVersion: 2.4.6\n",
    })
    assert len(result["candidates"]) == 1
    assert named(result, "foo")["package_root"] == "strange/foo"
    assert named(result, "foo")["release"]["status"] == "corroborated"


def test_header_aliases_or_duplicate_bytes_do_not_corroborate_generic_release():
    header = '#define FOO_VERSION "2.4.6"\n'
    result, _ = discover({"vendor/foo/a.h": header, "vendor/foo/b.h": header})
    assert named(result, "foo")["release"]["status"] == "inferred"
    assert len(result["candidates"]) == 1


def test_version_tuple_and_include_guard_are_literal_not_execution():
    result, _ = discover({"vendor/foo/foo.h": (
        "#ifndef FOO_H\n#define FOO_H\n"
        "#define FOO_VERSION_MAJOR 2\n#define FOO_VERSION_MINOR 4\n"
        "#define FOO_VERSION_PATCH 6\n#endif\n")})
    candidate = named(result, "foo")
    assert candidate["release"]["value"] == "2.4.6"
    assert candidate["release"]["status"] == "inferred"
    evidence = next(item for item in result["evidence"] if item["kind"] == "macro_version_tuple")
    assert evidence["selector"]["start_line"] == 3
    assert evidence["selector"]["end_line"] == 5


def test_competing_tuple_components_never_select_the_last_value():
    result, _ = discover({"vendor/foo/foo.h": (
        "#define FOO_VERSION_MAJOR 1\n#define FOO_VERSION_MAJOR 2\n"
        "#define FOO_VERSION_MINOR 4\n#define FOO_VERSION_PATCH 6\n")})
    assert named(result, "foo")["release"]["status"] == "conflicted"
    assert named(result, "foo")["release"]["value"] is None
    assert {"version_conflict", "unsupported_metadata"} <= kinds(result)
    assert any(item["value"] == "#define FOO_VERSION_MAJOR 1\n" for item in result["evidence"])


def test_release_synonym_tuple_behind_a_balanced_prelude_and_unrelated_conditional_macro():
    result, _ = discover({"vendor/lz4/lib/lz4.h": (
        '#if defined (__cplusplus)\nextern "C" {\n#endif\n'
        "#ifndef LZ4_H_2983827168210\n#define LZ4_H_2983827168210\n"
        "#define LZ4_VERSION_MAJOR    1    /* for breaking interface changes  */\n"
        "#define LZ4_VERSION_MINOR    9\n#define LZ4_VERSION_RELEASE  1\n"
        "#define LZ4_VERSION_NUMBER (LZ4_VERSION_MAJOR *100*100 + LZ4_VERSION_MINOR *100 + LZ4_VERSION_RELEASE)\n"
        "#define LZ4_LIB_VERSION LZ4_VERSION_MAJOR.LZ4_VERSION_MINOR.LZ4_VERSION_RELEASE\n"
        "#ifdef LZ4_DISABLE_DEPRECATE_WARNINGS\n#else\n"
        "#  define LZ4_GCC_VERSION (__GNUC__ * 100 + __GNUC_MINOR__)\n#endif\n"
        '#endif\n#if defined (__cplusplus)\n}\n#endif\n')})
    candidate = named(result, "lz4")
    assert candidate["release"]["value"] == "1.9.1"
    assert candidate["release"]["status"] == "inferred"
    assert "version_conflict" not in kinds(result)
    evidence = next(item for item in result["evidence"] if item["kind"] == "macro_version_tuple")
    assert (evidence["selector"]["start_line"], evidence["selector"]["end_line"]) == (6, 8)
    details = {gap["detail"] for gap in result["gaps"]}
    assert "conditional version macro is not evaluated" in details
    assert "version macro spells the literal version tuple; not evaluated" in details


def test_dated_version_string_releases_the_leading_number_through_the_prefix_alias():
    result, _ = discover({"vendor/bzip2/bzlib_private.h": (
        '#ifndef _BZLIB_PRIVATE_H\n#define _BZLIB_PRIVATE_H\n'
        '#define BZ_VERSION  "1.0.6, 6-Sept-2010"\n#endif\n')})
    candidate = named(result, "bzip2")
    assert candidate["release"]["value"] == "1.0.6"
    evidence = next(item for item in result["evidence"] if item["kind"] == "macro_version")
    assert evidence["value"] == '#define BZ_VERSION  "1.0.6, 6-Sept-2010"\n'
    assert "unsupported_metadata" not in kinds(result)
    result, _ = discover({"vendor/foo/foo.h": '#define FOO_VERSION "7 beta"\n'})
    assert "unsupported_metadata" in kinds(result)
    assert all(candidate["release"]["status"] == "unknown" for candidate in result["candidates"])


def test_conditional_redefinition_cannot_promote_an_unconditional_release():
    result, _ = discover({"vendor/zlib/zlib.h": (
        '#define ZLIB_VERSION "1.2.3"\n#ifdef OTHER\n#define ZLIB_VERSION "2.3.4"\n#endif\n')})
    assert named(result, "zlib")["identity"]["status"] == "corroborated"
    assert named(result, "zlib")["release"]["status"] == "inferred"
    assert "unsupported_metadata" in kinds(result)


def test_unsupported_numeric_encoding_does_not_replace_authoritative_string():
    result, _ = discover({"vendor/sqlite/sqlite.h": (
        '#define SQLITE_VERSION "3.45.0"\n#define SQLITE_VERSION_NUMBER 3045000\n')})
    assert named(result, "sqlite")["release"]["value"] == "3.45.0"
    assert named(result, "sqlite")["release"]["status"] == "corroborated"
    assert "unsupported_metadata" in kinds(result)


def test_packed_boost_and_literal_alias_agree_without_a_false_conflict():
    result, _ = discover({"vendor/boost/version.h": (
        '#define BOOST_VERSION 108600\n#define BOOST_LIB_VERSION "1_86"\n')})
    assert named(result, "boost")["release"]["value"] == "1.86.0"
    assert "version_conflict" not in kinds(result)


def test_oversized_numeric_encoding_is_unsupported_without_integer_evaluation_failure():
    result, _ = discover({"vendor/boost/version.h": "#define BOOST_VERSION " + "9" * 5000 + "\n"})
    assert "unsupported_metadata" in kinds(result)
    assert all(candidate["release"]["status"] == "unknown" for candidate in result["candidates"])


@pytest.mark.parametrize("text", [
    "#define FOO_VERSION (1 + 2)\n",
    "#define OPENSSL_VERSION_NUMBER 0x30000010L\n",
    '#if PLATFORM\n#define ZLIB_VERSION "1.2.3"\n#endif\n',
    '#define FOO_VERSION "1." "2.3"\n',
    "#define FOO_VERSION_MAJOR 1\n",
    '#define FOO_VERSION \\\n"1.2.3"\n',
])
def test_unsupported_version_constructs_are_explicit(text):
    result, _ = discover({"arbitrary/foo/version.h": text})
    assert "unsupported_metadata" in kinds(result)
    assert result["metrics"]["unsupported_files"] == 1
    assert all(candidate["release"]["status"] == "unknown" for candidate in result["candidates"])


def test_scoped_pkgconfig_and_cmake_metadata_and_upstream_claims():
    result, _ = discover({
        "vendor/foo/lib/pkgconfig/foo.pc": (
            "Name: foo\nVersion: 1.2.3\nURL: https://github.com/acme/foo\n"),
        "vendor/foo/README": (
            "Package: foo\nVersion: 1.2.3\nRepository: https://github.com/acme/foo.git\n"),
        "elsewhere/bar/barConfig.cmake": 'set(bar_VERSION "4.5.6")\n',
    })
    foo, bar = named(result, "foo"), named(result, "bar")
    assert foo["release"]["status"] == bar["release"]["status"] == "corroborated"
    assert foo["upstream"]["value"] == "https://github.com/acme/foo"
    assert foo["upstream"]["status"] == "corroborated"
    assert foo["repository"] is None
    assert bar["package_root"] == "elsewhere/bar"


def test_homepage_and_license_copyright_never_assert_upstream_or_version():
    result, _ = discover({
        "vendor/foo/foo.pc": "Name: foo\nVersion: 1.2.3\nURL: https://example.com/foo\n",
        "vendor/foo/LICENSE": "Copyright 2024 Famous Foo, https://github.com/wrong/foo\n",
        "vendor/foo/README": "Some prose calls foo 9.8.7 a dependency.\n",
    })
    assert named(result, "foo")["upstream"]["status"] == "unknown"
    assert named(result, "foo")["release"]["value"] == "1.2.3"


@pytest.mark.parametrize(("path", "text"), [
    ("vendor/foo/foo.pc", "Name: foo\nVersion: ${foo_version}\n"),
    ("vendor/foo/fooConfig.cmake", 'set(foo_VERSION "${OTHER}")\n'),
    ("vendor/foo/fooConfig.cmake", 'if(PLATFORM)\nset(foo_VERSION "1.2.3")\nendif()\n'),
])
def test_metadata_expansions_or_conditions_are_not_evaluated(path, text):
    result, _ = discover({path: text})
    assert "unsupported_metadata" in kinds(result)
    assert all(candidate["release"]["status"] == "unknown" for candidate in result["candidates"])


@pytest.mark.parametrize("flag", [
    "-I", "-isystem", "-iquote", "-idirafter", "-L", "/I", "/external:I", "/LIBPATH:",
])
@pytest.mark.parametrize("joined", [False, True])
def test_gcc_clang_msvc_path_arguments_are_mapped_and_scoped(flag, joined):
    path = "/target/custom/foo"
    argv = ["cc", flag + path] if joined else ["cc", flag, path]
    result, calls = discover({"custom/foo/sub/foo.h": '#define FOO_VERSION "1.2.3"\n'},
                             invocations=[command(argv)])
    candidate = named(result, "foo")
    assert candidate["package_root"] == "custom/foo"
    assert candidate["release"]["status"] == "inferred"
    assert calls == [("custom/foo/sub/foo.h", len('#define FOO_VERSION "1.2.3"\n') + 1)]
    evidence = next(item for item in result["evidence"] if item["kind"] == "path_hint")
    assert evidence["selector"]["json_pointer"] == ("/rows/0/argv/1" if joined else "/rows/0/argv/2")


def test_relative_paths_use_working_directory_and_cross_domain_mappings():
    row = command(["cc", "-I", "../custom/foo"], directory="build")
    result, _ = discover({"custom/foo/v.h": '#define FOO_VERSION "1.2.3"\n'}, invocations=[row])
    assert named(result, "foo")["package_root"] == "custom/foo"
    row = command(["cc", "-I/target/custom/foo"], root_id="build-unit",
                  path_mappings={"/target": {"domain": "target", "root_id": "target", "path": "."}})
    result, _ = discover({"custom/foo/v.h": '#define FOO_VERSION "1.2.3"\n'}, invocations=[row])
    assert len(result["candidates"]) == 1
    assert named(result, "foo")["root_id"] == "target"


def test_response_unmapped_absolute_and_outputs_are_not_read_or_dependencies():
    row = command(["cl", "/I", r"C:\sdk\include", "-L/usr/lib", "@/target/args.rsp",
                   "/Foout.lib", "/Fe", "another.dll", "-o", "ignored.a",
                   "/OUT:last.lib", "-lfoo"])
    result, calls = discover(invocations=[row])
    assert calls == []
    assert {"unmapped_path", "unsupported_response_file"} <= kinds(result)
    assert [candidate["native_name"] for candidate in result["candidates"]] == ["foo"]
    assert named(result, "foo")["release"]["status"] == "unknown"
    assert named(result, "foo")["package_root"].startswith("@command/")


def test_accepted_expanded_argv_uses_exact_expanded_selectors_without_response_file_gap():
    expanded = ["cc", "-lfoo"]
    row = command(["cc", "@args.rsp"], expanded_argv=expanded,
                  expanded_argv_sha256=hashlib.sha256(canonical_json(expanded)).hexdigest())
    result, _ = discover(invocations=[row])
    assert named(result, "foo")["release"]["status"] == "unknown"
    assert "unsupported_response_file" not in kinds(result)
    assert result["evidence"][0]["selector"]["json_pointer"] == "/rows/0/expanded_argv/1"
    row["expanded_argv_sha256"] = "b" * 64
    with pytest.raises(NativeInputIntegrityError, match="expanded"):
        discover(invocations=[row])


def test_joined_outputs_lowercase_msvc_and_root_escape_are_not_libraries():
    result, _ = discover(invocations=[command([
        "cl", "-oignored.a", "/foignored.lib", "/out:ignored.dll",
        "/libpath:/target/libs", "-I../../outside", "-lfoo"])])
    assert {candidate["native_name"] for candidate in result["candidates"]} == {"foo", "libs"}
    assert "unmapped_path" in kinds(result)


def test_posix_absolute_library_paths_are_not_lowercase_msvc_options():
    result, _ = discover(invocations=[command([
        "clang", "/inputs/libfoo.a", "/forward/libbar.a"])])
    assert {candidate["native_name"] for candidate in result["candidates"]} == {"foo", "bar"}
    assert "unmapped_path" in kinds(result)


def test_linker_framework_artifact_loader_and_filename_versions_are_only_hints():
    row = command(["clang", "-l", "z", "-lssl", "-Wl,-lcrypto", "-framework", "Cocoa",
                   "-l:libexact.so.7", "/target/vendor/foo/libfoo-1.2.3.a"])
    result, _ = discover(invocations=[row], artifacts=[
        artifact(loader_dependencies=["libssl.so.3", "libz.so.1.2.13"],
                 loader_soname="libfoo.so.1.2.3")])
    assert {"z", "ssl", "crypto", "cocoa", "exact", "foo-1.2.3", "foo"} <= {
        item["native_name"] for item in result["candidates"]}
    assert all(item["release"]["status"] == "unknown" for item in result["candidates"])
    assert all(item["identity"]["status"] == "inferred" for item in result["candidates"])
    assert "identity_conflict" not in kinds(result)
    assert all("json_pointer" in evidence["selector"] for evidence in result["evidence"])
    assert all(evidence["domain"] == "run" for evidence in result["evidence"])
    assert any(evidence["selector"]["json_pointer"] == "/artifacts/0/loader_dependencies/1"
               for evidence in result["evidence"])


def test_unassociated_metadata_is_not_borrowed_by_each_loader_package():
    result, _ = discover({"out/VERSION": "1.2.3\n"}, artifacts=[
        artifact(loader_dependencies=["libbar.so.1"])])
    assert {candidate["native_name"] for candidate in result["candidates"]} == {"foo", "bar"}
    assert all(candidate["release"]["status"] == "unknown" for candidate in result["candidates"])
    assert "ambiguous_root" in kinds(result)


def test_two_copies_and_nested_vendor_roots_never_borrow_versions():
    result, _ = discover({
        "vendor/one/zlib.h": '#define ZLIB_VERSION "1.2.3"\n',
        "vendor/two/zlib.h": '#define ZLIB_VERSION "1.3.1"\n',
        "vendor/one/deps/nested/zlib.h": '#define ZLIB_VERSION "1.0.0"\n',
    })
    assert {(item["package_root"], item["release"]["value"]) for item in result["candidates"]} == {
        ("vendor/one", "1.2.3"), ("vendor/two", "1.3.1"), ("vendor/one/deps/nested", "1.0.0")}
    assert len({item["candidate_id"] for item in result["candidates"]}) == 3
    assert "version_conflict" not in kinds(result)
    for candidate in result["candidates"]:
        assert candidate["candidate_id"] == candidate_identity(
            "snapshot-1", candidate["root_id"], candidate["package_root"], candidate["native_name"])


def test_broad_include_hint_cannot_coalesce_independent_copies_or_nested_packages():
    result, _ = discover({
        "custom/includes/one/foo.h": '#define FOO_VERSION "1.2.3"\n',
        "custom/includes/two/foo.h": '#define FOO_VERSION "2.3.4"\n',
    }, invocations=[command(["cc", "-I/target/custom/includes"])])
    copies = [candidate for candidate in result["candidates"] if candidate["native_name"] == "foo"]
    assert {candidate["package_root"] for candidate in copies} == {
        "custom/includes/one", "custom/includes/two"}
    assert "ambiguous_root" in kinds(result)
    assert all(candidate["release"]["status"] == "inferred" for candidate in copies)
    result, _ = discover({
        "custom/outer/README": "Package: outer\nVersion: 1.2.3\n",
        "custom/outer/nested/bar.h": '#define BAR_VERSION "2.3.4"\n',
    })
    assert named(result, "bar")["package_root"] == "custom/outer/nested"
    assert named(result, "bar")["release"]["value"] == "2.3.4"


def test_conflicting_versions_repositories_and_names_are_not_last_write_wins():
    result, _ = discover({
        "vendor/foo/a.h": '#define FOO_VERSION "1.2.3"\n',
        "vendor/foo/b.h": '#define FOO_VERSION "2.3.4"\n',
        "vendor/foo/README": (
            "Package: foo\nRepository: https://github.com/one/foo\n"
            "Repository: https://github.com/two/foo\n"),
    })
    foo = named(result, "foo")
    assert foo["release"]["status"] == foo["upstream"]["status"] == "conflicted"
    assert foo["release"]["value"] is foo["upstream"]["value"] is None
    assert foo["release"]["alternatives"] == ["1.2.3", "2.3.4"]
    assert {"version_conflict", "repository_conflict"} <= kinds(result)
    result, _ = discover({"vendor/foo/a.h": '#define FOO_VERSION "1.2.3"\n',
                          "vendor/foo/README": "Package: bar\nVersion: 1.2.3\n"})
    assert "identity_conflict" in kinds(result)
    assert all(candidate["identity"]["status"] == "conflicted"
               for candidate in result["candidates"])


def test_decode_and_read_failures_are_distinct_and_independent_evidence_survives():
    files, reader, _ = catalog({"a/one.h": b"\xff", "b/two.h": "ignored",
                                "c/zlib.h": '#define ZLIB_VERSION "1.3.1"\n'})
    def read(file, limit):
        if file["path"] == "b/two.h":
            raise PermissionError("test")
        return reader(file, limit)
    result = discover_native_dependencies(source_fingerprint="snapshot-1", files=files,
        invocations=[], artifacts=[], read_file=read, bounds=BOUNDS)
    assert {"decode_failed", "read_failed"} <= kinds(result)
    assert named(result, "zlib")["release"]["value"] == "1.3.1"
    assert result["metrics"]["read_files"] == 2
    assert result["metrics"]["selected_files"] == 3


@pytest.mark.parametrize("mutate", ["bytes", "size", "backing", "record", "argv", "duplicate"])
def test_accepted_identity_mismatch_raises_not_a_gap(mutate):
    files, reader, _ = catalog({"vendor/foo/foo.h": '#define FOO_VERSION "1.2.3"\n'})
    rows = []
    if mutate == "size":
        files[0]["size_bytes"] += 1
    elif mutate == "backing":
        files[0]["backing"] = {**REF, "sha256": "f" * 64}
    elif mutate == "argv":
        rows = [command(["cc", "-lfoo"], argv_sha256="b" * 64)]
    elif mutate == "duplicate":
        files.append({**files[0], "sha256": "b" * 64})
    def read(file, limit):
        data = reader(file, limit)
        if mutate == "record":
            file["sha256"] = "b" * 64
        return b"x" * len(data) if mutate == "bytes" else data
    with pytest.raises(NativeInputIntegrityError):
        discover_native_dependencies(source_fingerprint="snapshot-1", files=files,
            invocations=rows, artifacts=[], read_file=read, bounds=BOUNDS)


def test_workspace_backing_populated_by_reader_is_retained_and_verified():
    files, read, _ = catalog({"vendor/foo/v.h": '#define FOO_VERSION "1.2.3"\n'},
                             domain="workspace", root_id="build-unit")
    result = discover_native_dependencies(source_fingerprint="snapshot-1", files=files,
        invocations=[], artifacts=[], read_file=read, bounds=BOUNDS)
    assert result["evidence"][0]["backing"] == files[0]["backing"]
    assert result["candidates"][0]["root_id"] == "build-unit"
    files[0]["backing"] = None
    with pytest.raises(ValueError, match="backing"):
        discover_native_dependencies(source_fingerprint="snapshot-1", files=files,
            invocations=[], artifacts=[],
            read_file=lambda file, limit: b'#define FOO_VERSION "1.2.3"\n', bounds=BOUNDS)


@pytest.mark.parametrize("path", ["../foo.h", "/foo.h", r"C:\foo.h", "C:/foo.h",
                                  "a//foo.h", "a/./foo.h", r"a\foo.h", "a/\x00foo.h"])
def test_noncanonical_file_paths_are_rejected_before_read(path):
    files, _, _ = catalog({"foo.h": ""})
    files[0]["path"] = path
    with pytest.raises(ValueError, match="path"):
        discover_native_dependencies(source_fingerprint="snapshot-1", files=files,
            invocations=[], artifacts=[], read_file=lambda *_: pytest.fail("must not read"), bounds=BOUNDS)


@pytest.mark.parametrize("row", [
    {"root_id": "target", "argv": ["cc"]},
    command(["cc"], evidence_source={"artifact": REF, "json_pointer": "/bad~2pointer"}),
    command(["cc"], directory="../outside"),
    command(["cc"], path_mappings={"relative": "."}),
    {**command(["cc"]), "argv": ["cc", 1]},
])
def test_invalid_caller_records_fail_admission(row):
    with pytest.raises(ValueError):
        discover({}, invocations=[row])


@pytest.mark.parametrize(("bound", "value", "expected"), [
    ("file_limit", 1, 2),
    ("bytes_per_file", 1, 3),
    ("source_bytes_limit", 31, 2),
    ("root_limit", 1, 2),
    ("candidate_limit", 1, 2),
    ("evidence_limit", 1, 2),
    ("evidence_per_candidate", 1, 1),
    ("field_bytes", 2, None),
    ("path_chars", 3, 3),
    ("command_token_limit", 1, 2),
])
def test_every_bound_has_exact_stable_omissions_and_a_named_gap(bound, value, expected):
    contents = {"a/foo.h": '#define FOO_VERSION "1.2.3"\n',
                "b/bar.h": '#define BAR_VERSION "2.3.4"\n',
                "c/baz.h": '#define BAZ_VERSION "3.4.5"\n'}
    rows = []
    if bound == "evidence_per_candidate":
        contents = {"a/foo.h": '#define FOO_VERSION "1.2.3"\n',
                    "a/README": "Package: foo\n"}
    if bound == "command_token_limit":
        rows = [command(["cc", "-lone", "-ltwo"])]
    result, _ = discover(contents, invocations=rows, bounds=replace(BOUNDS, **{bound: value}))
    count = result["coverage"]["omission_counts"][bound]
    assert count == expected if expected is not None else count > 0
    assert "bounds" in kinds(result)
    assert all(len(item["evidence_ids"]) <= value for item in result["candidates"]) \
        if bound == "evidence_per_candidate" else True
    if bound in {"file_limit", "bytes_per_file", "source_bytes_limit", "path_chars"}:
        assert result["metrics"]["omitted_files"] == expected


def test_global_candidate_bound_includes_command_artifact_and_metadata_sources():
    result, _ = discover({"vendor/pc/foo.pc": "Name: foo\nVersion: 1.2.3\n"},
        invocations=[command(["cc", "-lcommand"])],
        artifacts=[artifact(loader_dependencies=["libloader.so.1"])],
        bounds=replace(BOUNDS, candidate_limit=1))
    assert len(result["candidates"]) == 1
    assert result["coverage"]["omission_counts"]["candidate_limit"] == 3


def test_root_and_byte_bounds_prevent_reads_rather_than_truncating_afterward():
    contents = {"a/foo.h": '#define FOO_VERSION "1.2.3"\n',
                "b/bar.h": '#define BAR_VERSION "2.3.4"\n'}
    result, calls = discover(contents, bounds=replace(BOUNDS, root_limit=1))
    assert len(calls) == result["metrics"]["read_files"] == result["metrics"]["roots_inspected"] == 1
    assert result["metrics"]["omitted_files"] == 1
    result, calls = discover(contents, bounds=replace(BOUNDS, bytes_per_file=1))
    assert not calls and result["metrics"]["bytes_read"] == 0
    result, calls = discover(contents, bounds=replace(BOUNDS, source_bytes_limit=30))
    assert len(calls) == 1
    assert result["metrics"]["bytes_read"] == len(contents["a/foo.h"].encode())


@pytest.mark.parametrize("bound", ["evidence_per_candidate", "evidence_limit"])
def test_evidence_omission_never_upgrades_a_conflict_into_an_asserted_release(bound):
    result, _ = discover({
        "vendor/zlib/a.h": '#define ZLIB_VERSION "1.2.3"\n',
        "vendor/zlib/b.h": '#define ZLIB_VERSION "2.3.4"\n',
    }, bounds=replace(BOUNDS, **{bound: 1}))
    candidate = named(result, "zlib")
    assert candidate["release"]["status"] in {"inferred", "conflicted", "unknown"}
    assert "version" not in candidate["metadata"]
    assert "bounds" in kinds(result)


def test_file_budget_is_global_across_target_and_detached_workspace_records():
    target, target_reader, _ = catalog({"a/zlib.h": '#define ZLIB_VERSION "1.2.3"\n'})
    workspace, workspace_reader, _ = catalog({"a/foo.h": '#define FOO_VERSION "2.3.4"\n'},
                                            domain="workspace", root_id="build")
    calls = []
    def read(record, limit):
        calls.append(record["domain"])
        return (target_reader if record["domain"] == "target" else workspace_reader)(record, limit)
    result = discover_native_dependencies(source_fingerprint="snapshot-1", files=workspace + target,
        invocations=[], artifacts=[], read_file=read, bounds=replace(BOUNDS, file_limit=1))
    assert calls == ["target"]
    assert result["metrics"]["omitted_files"] == 1
    assert result["coverage"]["omission_counts"]["file_limit"] == 1


def test_deterministic_replay_permuted_inputs_and_true_zero():
    contents = {"vendor/foo/v.h": '#define FOO_VERSION "1.2.3"\n',
                "vendor/foo/README": "Package: foo\nVersion: 1.2.3\n",
                "vendor/bar/zlib.h": '#define ZLIB_VERSION "1.3.1"\n'}
    files, read, _ = catalog(contents)
    rows = [command(["cc", "-lfoo"]), command(["cc", "-lbar"], command_id="cmd-2")]
    artifacts = [artifact(loader_dependencies=["libz.so.1"]), artifact("out/libbar.a")]
    def run(files, rows, artifacts):
        return discover_native_dependencies(source_fingerprint="snapshot-1", files=files,
            invocations=rows, artifacts=artifacts, read_file=read, bounds=BOUNDS)
    assert canonical_json(run(files, rows, artifacts)) == canonical_json(
        run(list(reversed(files)), list(reversed(rows)), list(reversed(artifacts))))
    empty, calls = discover()
    assert empty["candidates"] == empty["evidence"] == empty["gaps"] == calls == []
    assert all(value == 0 for value in empty["metrics"].values())


def test_normalization_preserves_legacy_pc_version_and_root_scoped_native_copies():
    legacy, _ = parse_native_candidates([], metadata_files=[{
        "path": "lib/foo.pc", "fields": {"Name": "foo", "Version": "1.2.3"}}])
    dependencies, _ = normalize_dependencies([], [], legacy,
                                             supported_hosts=("github.com",), max_dependencies=100)
    assert dependencies[0]["version"] == "1.2.3"
    result, _ = discover({
        "vendor/a/foo.h": '#define FOO_VERSION "1.2.3"\n',
        "vendor/b/foo.h": '#define FOO_VERSION "2.3.4"\n',
    })
    for candidate in result["candidates"]:
        candidate["metadata"]["version"] = "not-corroborated"
        candidate["version"] = "also-not-corroborated"
    dependencies, _ = normalize_dependencies([], [], result["candidates"],
                                             supported_hosts=("github.com",), max_dependencies=100)
    assert len(dependencies) == 2
    assert all(item["version"] is None and len(item["native_candidates"]) == 1
               for item in dependencies)
    assert len({item["dependency_id"] for item in dependencies}) == 2


def test_normalization_only_promotes_corroborated_release_and_preserves_purl_case():
    result, _ = discover({"vendor/foo/foo.pc": "Name: foo\nVersion: 1.2.3\n"})
    dependencies, _ = normalize_dependencies([], [], result["candidates"],
                                             supported_hosts=("github.com",), max_dependencies=100)
    assert dependencies[0]["version"] == "1.2.3"
    packages = [{"name": "a", "purl": "pkg:generic/Acme@1?arch=X64"},
                {"name": "a", "purl": "pkg:generic/acme@1?arch=x64"}]
    dependencies, _ = normalize_dependencies([], packages, [],
                                             supported_hosts=("github.com",), max_dependencies=100)
    assert len(dependencies) == 2
    assert {item["purl"] for item in dependencies} == {item["purl"] for item in packages}


def test_normalization_preserves_legacy_coalescing_without_overwriting_native_candidates():
    observations = [{"candidate_id": "native-a", "native_name": "foo", "observations": []},
                    {"candidate_id": "native-b", "native_name": "foo", "observations": []}]
    first, _ = normalize_dependencies([], [], observations,
                                      supported_hosts=("github.com",), max_dependencies=100)
    second, _ = normalize_dependencies([], [], list(reversed(observations)),
                                       supported_hosts=("github.com",), max_dependencies=100)
    assert canonical_json(first) == canonical_json(second)
    assert len(first) == 1 and len(first[0]["native_candidates"]) == 2


def test_linker_runtime_libs_dynamic_linker_and_relative_build_outputs_are_excluded():
    link_cmd = command(
        [
            "c++",
            "-Wl,-dynamic-linker,/lib64/ld-linux-x86-64.so.2",
            "-Wl,-rpath,/opt/sdk/lib",
            "-Wl,-soname,libapp.so.1",
            "-dynamic-linker",
            "/lib64/ld-linux-x86-64.so.2",
            "libsmoke_lz4.a",
            "-lc",
            "-lm",
            "-lpthread",
            "-ldl",
            "-lrt",
            "-lgcc",
            "-lgcc_s",
            "-lstdc++",
            "-lssl",
            "-o",
            "smoke_server",
        ],
        domain="workspace",
        root_id="u1",
        directory="build",
        build_outputs=("build/libsmoke_lz4.a", "build/smoke_server"),
    )
    server_bin = artifact(
        "build/smoke_server",
        domain="workspace",
        root_id="u1",
        build_output=True,
        build_outputs=("build/libsmoke_lz4.a", "build/smoke_server"),
        loader_soname="libsmoke_server.so.1",
        loader_dependencies=[
            "libc.so.6",
            "libm.so.6",
            "libstdc++.so.6",
            "libgcc_s.so.1",
            "ld-linux-x86-64.so.2",
            "libcrypto.so.3",
        ],
    )
    result, _ = discover(invocations=[link_cmd], artifacts=[server_bin])
    assert sorted(c["native_name"] for c in result["candidates"]) == ["crypto", "ssl"]


def test_workspace_include_under_unmodified_target_locality_resolves_to_target_domain():
    contents = {"third_party/zlib/zlib.h": '#define ZLIB_VERSION "1.2.11"\n'}
    argv = [
        "/usr/bin/cc",
        "-I/workspace/third_party/zlib",
        "-c",
        "/workspace/third_party/zlib/adler32.c",
        "-o",
        "CMakeFiles/smoke_zlib.dir/third_party/zlib/adler32.c.o",
    ]
    ws_cmd = {
        "domain": "workspace",
        "root_id": "build-unit-1",
        "directory": "build",
        "argv": argv,
        "argv_sha256": hashlib.sha256(canonical_json(argv)).hexdigest(),
        "command_id": "cmd-ws-1",
        "path_mappings": {
            "/workspace": {"domain": "workspace", "root_id": "build-unit-1", "path": "."},
            "/target": {"domain": "target", "root_id": "target", "path": "."},
        },
        "evidence_source": {"artifact": dict(REF), "json_pointer": "/rows/0"},
    }
    result, _ = discover(contents, invocations=[ws_cmd])
    assert [c["native_name"] for c in result["candidates"]] == ["zlib"]
    zlib = result["candidates"][0]
    assert zlib["root_id"] == "target"
    assert zlib["package_root"] == "third_party/zlib"
    assert zlib["release"]["value"] == "1.2.11"
    assert "unmapped_path" not in kinds(result)


def test_normalization_coalesces_multi_command_link_flags_within_same_root():
    cmd_a = command(
        ["cc", "-lssl", "-o", "app_a"],
        command_id="cmd-a",
        evidence_source={"artifact": dict(REF), "json_pointer": "/rows/0"},
    )
    cmd_b = command(
        ["cc", "-lssl", "-o", "app_b"],
        command_id="cmd-b",
        evidence_source={"artifact": dict(REF), "json_pointer": "/rows/1"},
    )
    cmd_other = command(
        ["cc", "-lssl", "-o", "app_c"],
        command_id="cmd-c",
        root_id="unit-2",
        evidence_source={"artifact": dict(REF), "json_pointer": "/rows/2"},
    )
    result, _ = discover(invocations=[cmd_a, cmd_b, cmd_other])
    assert len(result["candidates"]) == 3
    dependencies, gaps = normalize_dependencies(
        [], [], result["candidates"], supported_hosts=("github.com",), max_dependencies=100,
    )
    assert gaps == []
    assert len(dependencies) == 2
    counts = sorted(len(dep["native_candidates"]) for dep in dependencies)
    assert counts == [1, 2]


def test_first_party_build_modules_and_docs_excluded_while_vendored_and_embedded_preserved():
    contents = {
        # Root target build descriptors + internal first-party C modules with own build files:
        "meson.build": "project('demo_game', 'c')\n",
        "Makefile.am": "SUBDIRS = common ai dependencies client\n",
        "common/Makefile.am": "noinst_LIBRARIES = libcommon.a\n",
        "common/meson.build": "common_lib = static_library('common', 'game.c')\n",
        "common/game.h": "#ifndef FC__GAME_H\n#define FC__GAME_H\nint game_init(void);\n#endif\n",
        "common/game.c": '#include "game.h"\nint game_init(void) { return 0; }\n',
        "ai/default/CMakeLists.txt": "add_library(ai_default STATIC daidiplomacy.c)\n",
        "ai/default/daidiplomacy.h": "void dai_diplomacy(void);\n",
        "ai/default/daidiplomacy.c": '#include "daidiplomacy.h"\nvoid dai_diplomacy(void) {}\n',
        # Non-code documentation with numbered prose heading:
        "doc/README.packaging": "Example 1\n=========\nStep 2\n",
        # First-party GUI module containing an embedded third-party C library without its own build file:
        "client/gui-sdl3/meson.build": "executable('client-sdl3', 'mapview.c', 'SDL3_gfx/SDL3_rotozoom.c')\n",
        "client/gui-sdl3/mapview.h": "void mapview_draw(void);\n",
        "client/gui-sdl3/mapview.c": '#include "mapview.h"\nvoid mapview_draw(void) {}\n',
        "client/gui-sdl3/SDL3_gfx/SDL3_rotozoom.h": "void rotozoomSurface(void);\n",
        "client/gui-sdl3/SDL3_gfx/SDL3_rotozoom.c": '#include "SDL3_rotozoom.h"\nvoid rotozoomSurface(void) {}\n',
        # Genuine vendored library under dependencies/ WITH its own build file:
        "dependencies/cvercmp/Makefile.am": "noinst_LIBRARIES = libcvercmp.a\n",
        "dependencies/cvercmp/cvercmp.h": "int cvercmp(const char *a, const char *b);\n",
        "dependencies/cvercmp/cvercmp.c": '#include "cvercmp.h"\nint cvercmp(const char *a, const char *b) { return 0; }\n',
    }
    invocations = [
        command(
            [
                "cc",
                "-Icommon",
                "-Iai/default",
                "-Iclient/gui-sdl3",
                "-Iclient/gui-sdl3/SDL3_gfx",
                "-Idependencies/cvercmp",
                "-c",
                "client/gui-sdl3/mapview.c",
                "-o",
                "mapview.o",
            ],
            command_id="cmd-compile",
        )
    ]
    result, _ = discover(contents, invocations=invocations)
    by_root = {c["package_root"]: c["native_name"] for c in result["candidates"]}
    assert by_root == {
        "client/gui-sdl3/SDL3_gfx": "sdl3-gfx",
        "dependencies/cvercmp": "cvercmp",
    }


def test_vendored_c_header_and_version_file_patterns_extract_corroborated_releases():
    contents = {
        "dependencies/lua-5.5/Version.txt": "Sources here are from lua-5.5.1\n",
        "dependencies/lua-5.5/src/lua.h": (
            "#define LUA_VERSION_MAJOR_N\t5\n"
            "#define LUA_VERSION_MINOR_N\t5\n"
            "#define LUA_VERSION_RELEASE_N\t1\n"
            "#define LUA_VERSION_NUM  (LUA_VERSION_MAJOR_N * 100 + LUA_VERSION_MINOR_N)\n"
            "#define LUA_VERSION_MAJOR\tLUAI_TOSTR(LUA_VERSION_MAJOR_N)\n"
            "#define LUA_VERSION_MINOR\tLUAI_TOSTR(LUA_VERSION_MINOR_N)\n"
            "#define LUA_VERSION_RELEASE\tLUAI_TOSTR(LUA_VERSION_RELEASE_N)\n"
            '#define LUA_VERSION\t"Lua " LUA_VERSION_MAJOR "." LUA_VERSION_MINOR\n'
            '#define LUA_RELEASE\tLUA_VERSION "." LUA_VERSION_RELEASE\n'
        ),
        "dependencies/lua-5.5/src/lundump.h": (
            "#define LUAC_VERSION\t(LUA_VERSION_MAJOR_N*16+LUA_VERSION_MINOR_N)\n"
        ),
        "dependencies/luasql/src/luasql.h": (
            '#define LUASQL_VERSION_NUMBER "2.8.1"\n'
            '#define LUASQL_VERSION "LuaSQL " LUASQL_VERSION_NUMBER\n'
        ),
        "dependencies/tolua-5.2/README": (
            "This is  tolua-5.2.4\n"
            "This is  tolua-5.1\n"
        ),
        "dependencies/tolua-5.2/Version.txt": (
            "This is tolua-5.2.4 modified for Freeciv usage.\n"
        ),
        "dependencies/tolua-5.2/include/tolua.h": (
            '#define TOLUA_VERSION "tolua 5.2.4"\n'
        ),
        "dependencies/tinycthread/tinycthread.h": (
            "#define TINYCTHREAD_VERSION_MAJOR 1\n"
            "#define TINYCTHREAD_VERSION_MINOR 2\n"
            "#define TINYCTHREAD_VERSION ((TINYCTHREAD_VERSION_MAJOR << 16) | TINYCTHREAD_VERSION_MINOR)\n"
        ),
    }
    result, _ = discover(contents)
    releases = {
        c["package_root"]: (c["release"]["status"], c["release"]["value"])
        for c in result["candidates"]
    }
    # Two-file agreement (Version.txt + header) corroborates during discovery; single-header
    # roots extract inferred release claims in discovery and corroborate during investigation.
    assert releases == {
        "dependencies/lua-5.5": ("corroborated", "5.5.1"),
        "dependencies/luasql": ("inferred", "2.8.1"),
        "dependencies/tolua-5.2": ("corroborated", "5.2.4"),
        "dependencies/tinycthread": ("inferred", "1.2"),
    }
    assert "version_conflict" not in kinds(result)


def test_meson_path_hint_flood_preserves_corroborated_vendored_releases_and_filters_meson_build_roots():
    contents = {
        "meson.build": "project('freeciv', 'c')\n",
        "Makefile.am": "SUBDIRS = client dependencies\n",
        "client/meson.build": "subdir('include')\n",
        "client/client_main.c": "int client_main(void) { return 0; }\n",
        # Defect I3: header-only first-party build subdirectory (0 .c files):
        "client/include/meson.build": "client_headers = files('gui_main_g.h')\n",
        "client/include/Makefile.am": "noinst_HEADERS = gui_main_g.h\n",
        "client/include/gui_main_g.h": "void ui_main(void);\n",
        # Defect I1: vendored C libraries with Version.txt/README.txt + header version macros:
        "dependencies/lua-5.5/Version.txt": "Sources here are from lua-5.5.1\n",
        "dependencies/lua-5.5/src/lua.h": (
            "#define LUA_VERSION_MAJOR_N\t5\n"
            "#define LUA_VERSION_MINOR_N\t5\n"
            "#define LUA_VERSION_RELEASE_N\t1\n"
        ),
        "dependencies/luasql/Version.txt": "LuaSQL 2.8.1\n",
        "dependencies/luasql/src/luasql.h": '#define LUASQL_VERSION_NUMBER "2.8.1"\n',
        "dependencies/tinycthread/README.txt": "TinyCThread v1.2\n",
        "dependencies/tinycthread/fc_tinycthread.h": (
            "#define TINYCTHREAD_VERSION_MAJOR 1\n"
            "#define TINYCTHREAD_VERSION_MINOR 2\n"
        ),
        "dependencies/tolua-5.2/Version.txt": "This is tolua-5.2.4 modified for Freeciv usage.\n",
        "dependencies/tolua-5.2/include/tolua.h": '#define TOLUA_VERSION "tolua 5.2.4"\n',
        # Genuine header-only third-party vendored library preserved:
        "dependencies/stb/stb_image.h": '#define STB_IMAGE_VERSION "2.29"\n',
    }
    workspace_contents = {
        # Defect I2 & I4: Meson *.p private target dir + out-of-tree build generated headers:
        "build/libfreeciv.so.p/packets_gen.h": "int packet_send(void);\n",
        "build/version_gen.h": '#define NEXT_STABLE_VERSION "3.4.0"\n',
        "build/packets_gen.c": "int packet_send(void) { return 0; }\n",
    }
    files, target_read, _ = catalog(contents)
    ws_files, ws_read, _ = catalog(workspace_contents, domain="workspace", root_id="u1")

    def combined_read(record, limit):
        if record["domain"] == "workspace":
            return ws_read(record, limit)
        return target_read(record, limit)

    # 80 Meson compile commands with redundant -I flags + distinct -I flags + .p + -I. + client/include:
    invocations = []
    for idx in range(80):
        argv = [
            "/usr/bin/cc",
            "-Ilibfreeciv.so.p",
            "-Ifreeciv-gtk4.p",
            "-I.",
            "-I/target/client/include",
            "-I/target/dependencies/lua-5.5/src",
            f"-I/target/dependencies/lua-5.5/sub_{idx}",
            "-I/target/dependencies/luasql/src",
            "-I/target/dependencies/tinycthread",
            "-I/target/dependencies/tolua-5.2/include",
            "-I/target/dependencies/stb",
            "-c",
            f"/target/client/file_{idx}.c",
            "-o",
            f"libfreeciv.so.p/file_{idx}.c.o",
        ]
        invocations.append(
            {
                "domain": "workspace",
                "root_id": "u1",
                "directory": "build",
                "argv": argv,
                "argv_sha256": hashlib.sha256(canonical_json(argv)).hexdigest(),
                "command_id": f"meson-cmd-{idx}",
                "path_mappings": {
                    "/workspace": {"domain": "workspace", "root_id": "u1", "path": "."},
                    "/target": {"domain": "target", "root_id": "target", "path": "."},
                },
                "evidence_source": {"artifact": dict(REF), "json_pointer": f"/commands/{idx}"},
            }
        )

    tight_bounds = replace(BOUNDS, evidence_per_candidate=4)
    result = discover_native_dependencies(
        source_fingerprint="snapshot-1",
        files=[*files, *ws_files],
        invocations=invocations,
        artifacts=[],
        read_file=combined_read,
        bounds=tight_bounds,
    )
    by_root = {
        c["package_root"]: (c["native_name"], c["release"]["status"], c["release"]["value"])
        for c in result["candidates"]
    }
    assert by_root == {
        "dependencies/lua-5.5": ("lua", "corroborated", "5.5.1"),
        "dependencies/luasql": ("luasql", "corroborated", "2.8.1"),
        "dependencies/stb": ("stb-image", "inferred", "2.29"),
        "dependencies/tinycthread": ("tinycthread", "corroborated", "1.2"),
        "dependencies/tolua-5.2": ("tolua", "corroborated", "5.2.4"),
    }
    # Redundant identical -I/target/dependencies/luasql/src across 80 commands deduplicated to 1 path_hint evidence:
    evidence_by_id = {e["evidence_id"]: e for e in result["evidence"]}
    luasql_cand = next(c for c in result["candidates"] if c["package_root"] == "dependencies/luasql")
    assert sum(1 for eid in luasql_cand["evidence_ids"] if evidence_by_id[eid]["kind"] == "path_hint") == 1
    assert not any("luasql" in g["detail"] for g in result["gaps"])


def test_di01_commented_single_and_split_macros_ignored_with_exact_active_line_numbers():
    from appsec_review.jobs.job_dependency_intelligence.curation import curate_native_components
    from appsec_review.jobs.job_dependency_intelligence.investigation import investigate_native_metadata
    from appsec_review.jobs.job_dependency_intelligence.native_inference_contracts import NativeInferenceBounds
    from appsec_review.jobs.job_dependency_intelligence.native_sbom_contracts import SbomBounds
    from appsec_review.jobs.job_dependency_intelligence.sbom import build_spdx

    # 1. Commented-only single, split, and C source comments never produce a release or SPDX versionInfo.
    comment_only_sources = {
        "vendor/foo/foo.h": (
            "/* Changelog:\n"
            '#define FOO_VERSION "0.9.0"\n'
            "#define FOO_VERSION_MAJOR 0\n"
            "#define FOO_VERSION_MINOR 9\n"
            "#define FOO_VERSION_PATCH 0\n"
            "*/\n"
            '// #define FOO_VERSION "0.9.1"\n'
            "// #define FOO_VERSION_MAJOR 0\n"
            "// #define FOO_VERSION_MINOR 9\n"
            "// #define FOO_VERSION_PATCH 1\n"
        ),
        "vendor/foo/version.c": "/*\nfoo 0.9.2\nThis is foo 0.9.2\n*/\nint foo_ver(void) { return 0; }\n",
    }
    comment_disc, _ = discover(comment_only_sources)
    foo_cand = named(comment_disc, "foo")
    assert foo_cand["release"]["value"] is None
    assert foo_cand["release"]["status"] == "unknown"
    assert comment_disc["gaps"] == []

    # 2. Commented single + split macros and C++14 digit separators before active split XXH_VERSION_*
    # and active single ZLIB_VERSION preserve exact physical line numbers through investigation & SPDX.
    active_sources = {
        "vendor/zlib/zlib.h": (
            "/* Historical release:\n"
            '#define ZLIB_VERSION "1.2.11"\n'
            "*/\n"
            '// #define ZLIB_VERSION "1.2.12"\n'
            'constexpr int ZLIB_BUF = 4\'096; /* #define ZLIB_VERSION "0.9.0" */\n'
            '#define ZLIB_NOTE "/* not a comment */ // still string"\n'
            '#define ZLIB_VERSION "1.3.1"\n'
        ),
        "vendor/xxhash/xxhash.h": (
            "#ifndef XXHASH_H\n"
            "#define XXHASH_H 1\n"
            "/*\n"
            '#define XXH_VERSION "0.5.0"\n'
            "#define XXH_VERSION_MAJOR 0\n"
            "#define XXH_VERSION_MINOR 6\n"
            "#define XXH_VERSION_RELEASE 0\n"
            "*/\n"
            "// #define XXH_VERSION_MAJOR 9\n"
            "#define XXH_VERSION_MAJOR (0)\n"
            "#define XXH_VERSION_MINOR (8)\n"
            "#define XXH_VERSION_RELEASE (2)\n"
            "#endif\n"
        ),
    }
    files, reader, _ = catalog(active_sources)
    disc = discover_native_dependencies(
        source_fingerprint="f" * 64,
        files=files,
        invocations=[],
        artifacts=[],
        read_file=reader,
        bounds=BOUNDS,
    )
    assert disc["gaps"] == []
    zlib_cand = named(disc, "zlib")
    xxh_cand = named(disc, "xxhash")
    assert zlib_cand["release"]["value"] == "1.3.1"
    assert zlib_cand["release"]["status"] == "corroborated"
    assert xxh_cand["release"]["value"] == "0.8.2"

    ev_by_id = {e["evidence_id"]: e for e in disc["evidence"]}
    zlib_ev = ev_by_id[zlib_cand["release"]["evidence_ids"][0]]
    assert (zlib_ev["selector"]["start_line"], zlib_ev["selector"]["end_line"]) == (7, 7)
    xxh_ev = ev_by_id[xxh_cand["release"]["evidence_ids"][0]]
    assert (xxh_ev["selector"]["start_line"], xxh_ev["selector"]["end_line"]) == (10, 12)

    curated = curate_native_components(disc, files, propose=None, bounds=NativeInferenceBounds())
    investigated = investigate_native_metadata(
        curated["discovery"], files, read_file=reader, propose=None, bounds=NativeInferenceBounds()
    )
    spdx = build_spdx(
        source_fingerprint="f" * 64,
        created="2026-12-16T00:00:00Z",
        baselines=[],
        discovery=investigated["discovery"],
        input_identities=[dict(REF)],
        bounds=SbomBounds(65536, 100, 262144, 16384),
    )
    spdx_versions = {p["name"]: p.get("versionInfo") for p in spdx["document"]["packages"]}
    assert spdx_versions["zlib"] == "1.3.1"
