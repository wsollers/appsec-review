"""Whatever a target contains, a review goes on: what can't be read is a named gap and never an error of the step."""
from __future__ import annotations

from collections.abc import Callable
import errno
import io
import json
import os
from pathlib import Path
import struct
import tarfile
from types import SimpleNamespace
import zipfile

import pytest
import yaml

from appsec_review import document_issues
from appsec_review.indexing import document_interfaces
from appsec_review.jobs.archives import ARCHIVE_ERRORS, blame_archive
from appsec_review.jobs.cataloging import inventory, raw_snapshot
from appsec_review.jobs.job_artifact_security_analysis import formats
from appsec_review.jobs.job_dependency_intelligence.reachability import _python_symbol_uses
from appsec_review.jobs.job_language_build import python
from appsec_review.jobs.job_post_build_security_assessment import job as post_build
from appsec_review.jobs.job_project_build import job as project_build
from appsec_review.jobs.job_remediation_validation.static_validator import extract_declared_functions, verify_patched_syntax
from appsec_review.jobs.job_source_only_judgment.findings import _weakness
from appsec_review.library_reachability import names
from appsec_review.python_source import parse_python, python_literal
from appsec_review.retrieval.rule_tags import cwe_candidates
from appsec_review.retrieval.source_resolution import SourceUnreadable, _read_exact, read_source_bytes
from appsec_review.review import evidence
from appsec_review.storage import canonical_json, file_sha256
from appsec_review.storage.odd_names import decode_path, storable_path

ODD = b"caf\xe9.py"


def _zip(path: Path, *, name: str = "pkg/a.py", version: int = 20, method: int = 0, flags: int = 0, extra: bytes = b"") -> Path:
    """A package whose central directory asks for something ``zipfile`` can't do."""
    with zipfile.ZipFile(path, "w") as archive:
        info = zipfile.ZipInfo(name)
        archive.writestr(info, b"x")
    data = bytearray(path.read_bytes())
    at = data.index(b"PK\x01\x02")
    struct.pack_into("<H", data, at + 6, version)
    struct.pack_into("<H", data, at + 8, flags)
    struct.pack_into("<H", data, at + 10, method)
    struct.pack_into("<H", data, 6, flags)
    struct.pack_into("<H", data, 8, method)
    if extra:
        name_end = at + 46 + len(name)
        data[name_end:name_end] = extra
        struct.pack_into("<H", data, at + 30, len(extra))
        end = data.index(b"PK\x05\x06")
        struct.pack_into("<I", data, end + 12, end - at)
    path.write_bytes(bytes(data))
    return path


ODD_ARCHIVES: dict[str, Callable[[Path], Path]] = {
    "unsupported-version": lambda path: _zip(path, version=255),
    "cut-extra-field": lambda path: _zip(path, extra=struct.pack("<HH", 1, 40) + b"\0\0\0\0"),
    "name-is-not-utf8": lambda path: _zip(path, flags=0x800) and _break_name(path),
    "cut": lambda path: _cut(_zip(path)),
}


def _break_name(path: Path) -> Path:
    path.write_bytes(path.read_bytes().replace(b"pkg/a.py", b"pkg/\xff.py"))
    return path


def _cut(path: Path) -> Path:
    path.write_bytes(path.read_bytes()[:-30])
    return path


@pytest.mark.parametrize("kind", sorted(ODD_ARCHIVES))
def test_an_archive_that_cannot_be_read_is_a_named_gap(tmp_path: Path, kind: str) -> None:
    package = ODD_ARCHIVES[kind](tmp_path / "odd.whl")
    rows, gaps = python.package_contents(package, tmp_path)
    assert rows == [] and gaps == ["odd.whl: package archive could not be inspected"]
    assert formats.classify(package, {"kind": "wheel"})["corrupt"] is True
    assert formats.inspect_archive(package)["gaps"]
    digest = file_sha256(package)
    unit = SimpleNamespace(job=SimpleNamespace(
        run_root=tmp_path, events=SimpleNamespace(write=lambda *_args, **_fields: None)), unit_root=tmp_path / "unit")
    provenance = post_build._family_provenance(unit, "case", {"family": "python", "artifacts": [
        {"path": package.name, "sha256": digest, "kind": "wheel"}]})
    assert provenance["artifacts"] == [] and "odd.whl" in " ".join(provenance["gaps"])
    package.rename(tmp_path / "odd.apk")
    assert project_build._validate_expected_outputs(tmp_path, {"expected_outputs": ["odd.apk"]}) == [
        "required APK is not a valid ZIP archive: odd.apk"]


@pytest.mark.parametrize("change", [{"flags": 1}, {"method": 77}], ids=["encrypted", "unknown-method"])
def test_members_that_cannot_be_unpacked_are_a_named_gap(tmp_path: Path, change: dict) -> None:
    package = _zip(tmp_path / "odd.apk", name="application.properties", **change)
    risks, gaps = formats._packaged_archive_risks(package, formats.ArchiveLimits())
    assert risks == [] and len(gaps) == 1
    assert project_build._validate_expected_outputs(tmp_path, {"expected_outputs": ["odd.apk"]}) == [
        "required APK is not a valid ZIP archive: odd.apk"]


def test_a_machine_fault_while_an_archive_is_read_stays_a_fault(tmp_path: Path, monkeypatch) -> None:
    package = _zip(tmp_path / "good.whl")

    def full(*_args, **_kwargs):
        raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))

    monkeypatch.setattr(zipfile, "ZipFile", full)
    for read in (lambda: python.package_contents(package, tmp_path), lambda: formats.inspect_archive(package),
                 lambda: formats.classify(package, {"kind": "wheel"})):
        with pytest.raises(OSError, match="Too many open files"):
            read()
    for kind in (NotImplementedError, RuntimeError, ValueError, struct.error, zipfile.BadZipFile, tarfile.TarError):
        assert issubclass(kind, ARCHIVE_ERRORS)
        blame_archive(kind("odd"))


def test_a_tar_member_name_that_is_not_utf8_can_be_stored(tmp_path: Path) -> None:
    package = tmp_path / "odd.tar.gz"
    with tarfile.open(package, "w:gz", format=tarfile.GNU_FORMAT) as archive:
        info = tarfile.TarInfo("pkg/" + os.fsdecode(ODD))
        info.size = 1
        archive.addfile(info, io.BytesIO(b"x"))
    [row], gaps = python.package_contents(package, tmp_path)
    assert row["member"] == decode_path(b"pkg/" + ODD) and gaps == []
    canonical_json(row).decode("utf-8")
    canonical_json(formats.inspect_archive(package)).decode("utf-8")


def test_a_file_name_that_is_not_utf8_is_left_out_of_the_catalog_by_name(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text("x = 1\n", encoding="utf-8")
    plain = raw_snapshot(tmp_path)["sha256"]
    odd = os.fsencode(tmp_path) + b"/"
    with open(odd + ODD, "wb") as stream:
        stream.write(b"y = 2\n")
    os.mkdir(odd + b"d\xff")
    with open(odd + b"d\xff/inner.py", "wb") as stream:
        stream.write(b"z = 3\n")
    os.symlink(b"nowhere-\xfe", odd + b"link")
    found = inventory(tmp_path)
    assert [item["path"] for item in found["files"]] == ["main.py"]
    assert {(gap["path"], gap["reason"]) for gap in found["gaps"]} == {
        (decode_path(ODD), "path_not_utf8"), (decode_path(b"d\xff"), "path_not_utf8"), ("link", "symlink_excluded")}
    assert found["snapshot"]["sha256"] != plain and found["snapshot"]["file_count"] == 3


def test_odd_text_is_stored_as_an_escape_and_reads_back_unchanged() -> None:
    odd = {"path": os.fsdecode(ODD), "plain": "?\n"}
    stored = canonical_json(odd)
    assert json.loads(stored) == odd and stored.decode("utf-8") == '{"path":"caf\\udce9.py","plain":"?\\n"}\n'
    assert storable_path("ordinary/?.py") == "ordinary/?.py"
    assert storable_path(os.fsdecode(ODD)) == decode_path(ODD) != storable_path(os.fsdecode(b"caf\xe8.py"))


TOO_COMPLEX = {"chain of signs": "x = " + "-" * 20_000 + "1\n", "long branch": "if 1:\n pass\n" + "elif 1:\n pass\n" * 20_000,
               "long sum": "x = 1" + " + 1" * 20_000 + "\n", "large": "#" * 2_000_001}


@pytest.mark.parametrize("text", TOO_COMPLEX.values(), ids=TOO_COMPLEX.keys())
def test_too_complex_python_is_unusable_code_and_no_full_memory(text: str) -> None:
    with pytest.raises(SyntaxError):
        parse_python(text)
    with pytest.raises(ValueError):
        python_literal(text.removeprefix("x = "))
    assert _python_symbol_uses(text, "a.py", set())[2] == ["reachability_python_parse_failed:a.py"]
    assert verify_patched_syntax(text, "python")[0] is False
    assert extract_declared_functions(text, "python") == set()


def test_a_full_memory_while_python_is_parsed_stays_a_fault(monkeypatch) -> None:
    def full(*_args, **_kwargs):
        raise MemoryError

    monkeypatch.setattr("ast.parse", full)
    for read in (parse_python, python_literal):
        with pytest.raises(MemoryError):
            read("x = 1")


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
@pytest.mark.parametrize("closed", ["file", "folder"])
def test_a_target_file_that_cannot_be_opened_is_unavailable_but_a_file_of_the_run_is_a_fault(tmp_path: Path, closed: str) -> None:
    path = tmp_path / "folder" / "a.py"
    path.parent.mkdir()
    path.write_bytes(b"x = 1\n")
    reference = {"path": "folder/a.py", "sha256": file_sha256(path), "size_bytes": 6}
    blocked, mode = (path, 0o600) if closed == "file" else (path.parent, 0o700)
    blocked.chmod(0)
    try:
        with pytest.raises(SourceUnreadable, match="Permission denied"):
            read_source_bytes(tmp_path, tmp_path, target_snapshot="s", path=reference["path"], sha256=reference["sha256"])
        with pytest.raises(PermissionError):
            _read_exact(tmp_path, reference, 100)
    finally:
        blocked.chmod(mode)


@pytest.mark.parametrize(("declared", "size"), [
    ("char buf[64];", 64), ("char buf[0x20];", 32), ("char buf[010];", 8), ("char buf[08];", None), ("char buf[0];", None),
    (f"char buf[{'9' * 5000}];", None),
], ids=["decimal", "hexadecimal", "octal", "no-octal", "none", "endless"])
def test_the_size_of_a_target_array_is_read_as_c_reads_it(declared: str, size: int | None) -> None:
    source = [{"identity": "asr:source_file:x"}]
    core = SimpleNamespace(
        limits=SimpleNamespace(max_results=100),
        find=lambda **query: {"status": "ok", "results": [] if query.get("kind") == "guard_fact" else source},
        read_source_lines=lambda **_query: ({"lines": ["void f(char *s) {", declared, "strcpy(buf, s); }"]}, None))
    assert evidence._infer_callee_capacity(core, {"location": {"path": "a.c", "start_line": 1}}) == size


@pytest.mark.parametrize(("number", "bounds"), [("0x0f", True), ("017", True), ("077", False), ("08", False),
                                                ("9" * 5000, False)], ids=["hexadecimal", "octal", "wide", "no-octal", "endless"])
@pytest.mark.parametrize("code", [("copy(buf, n & {});",), ("n = n & {};", "copy(buf, n);"), ("n = min(n, {});", "copy(buf, n);"),
                                  ("if (n > {}) return;", "copy(buf, n);")], ids=["argument", "assigned", "clamp", "return"])
def test_a_bound_in_target_code_is_read_as_c_reads_it(code: tuple[str, ...], number: str, bounds: bool) -> None:
    lines = ("void f(int n) {", *(line.format(number) for line in code))
    core = SimpleNamespace(find=lambda **_query: {"results": [{"location": {"start_line": 1}}]})
    call = {"location": {"path": "a.c", "start_line": len(lines)},
            "payload": {"result": {"caller": {"symbol": "asr:symbol:f"}, "callee": {"name": "copy"}}}}
    assert evidence._single_call_site_masks_or_bounds_arg(core, call, callee_capacity=32, files={"a.c": lines}) is bounds


@pytest.mark.parametrize("digits", ["9" * 5000, "\u00b2"], ids=["endless", "superscript"])
def test_a_number_that_is_none_in_target_text_is_no_error(digits: str) -> None:
    document = yaml.compose("a: [1, 2]")
    assert document_interfaces._step_json_pointer(document, f"#/a/{digits}") is None
    assert document_issues._resolve_openapi_pointer(document, f"#/a/{digits}") is None
    assert cwe_candidates(digits, allow_bare_int=True) == []
    assert _weakness(f"CWE-{digits}") == ""
    for name in (f"_Z{digits}f", f"_ZN{digits}fE", f"_Z1fI{digits}aE", f"_Z1fILi{digits}EE"):
        assert names.qualified(name)
