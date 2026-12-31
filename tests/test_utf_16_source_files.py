"""UTF-16 source files stay in the target catalog and in every job that reads its file list."""
from __future__ import annotations

import json
from pathlib import Path
import re

import pytest

from appsec_review.graph.crosscheck import SourceFile
from appsec_review.jobs.cataloging import inventory
from appsec_review.jobs.job_target_catalog import job as catalog
from appsec_review.retrieval import RetrievalCore
from appsec_review.review.package_view import ViewLimits, build_view
from appsec_review.review.packages import (
    PackageSettings, assemble_packages, publish_packages, resolve_package_document,
)
from appsec_review.review.scope import accept_manifest
from appsec_review.runtime.resume import ResumePlanner
from tests.fixtures.inference_review.builder import build_accepted_index_set
from tests.unit.job_security_tagging.helpers import SNAPSHOT
from tests.unit.job_security_tagging.test_audit_semantics import AcceptedIndexes, collect
from tests.unit.job_target_catalog.support import (
    COMPONENTS, DEPENDENCIES, INDEX_UNITS, PARTITION, SYSTEMS, capture_indexes, context, handler, partition, source,
)
from tests.unit.runtime.test_seq15_repair_validation_speedup import _make_runner

CPP = ("#include <openssl/evp.h>\r\n#include <cstring>\r\n"
       "// Caf\u00e9 \U0001f600 \u0a0d\r\n"
       "int copy_name(char* out, const char* in) {\r\n    strcpy(out, in);\r\n    return 0;\r\n}\r\n")
VB = ("Imports System\r\nPublic Class Login\r\n  Public Function Check(name As String) As Boolean\r\n"
      "    Return True\r\n  End Function\r\nEnd Class\r\n")
RC = ("#include \"resource.h\"\r\n// Zeichenkette \u00fc\r\nIDI_ICON1 ICON \"app.ico\"\r\n"
      "STRINGTABLE\r\nBEGIN\r\n  1 \"secret\"\r\nEND\r\n")
PYTHON = "import jwt\nPASSWORD = 'x'\n"


def _big_endian(text: str) -> bytes:
    return b"\xfe\xff" + text.encode("utf-16-be")


def _write(root: Path, files: dict[str, bytes]) -> None:
    for path, data in files.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes(data)


def _accepted_catalog(tmp_path: Path, files: dict[str, bytes]):
    """Run every unit of the target catalog on ``files``; return its outputs and the opened indexes."""
    tmp_path.mkdir(exist_ok=True)
    outputs: dict = {}

    def unit(unit_id):
        made = context(tmp_path, unit_id, outputs)
        made.job.run_root = tmp_path / "runs/2026-12-31-0001"
        made.job.attempt_root = made.job.run_root / "jobs/job_target_catalog/default/attempt_0001"
        made.job.run_id = made.job.run_root.name
        made.job.config.inventory_max_file_bytes = 40960
        made.job.source_fingerprint = SNAPSHOT
        return made

    job = unit("setup").job
    _write(job.target_root, files)
    for work in catalog.build_job().units:
        outputs[work.unit_id] = work.handler(unit(work.unit_id))
    manifest = outputs["publish_catalog.publish_handoff"]["index_manifest"]
    pinned = {"manifest_path": job.run_root / manifest["path"], "manifest_sha256": manifest["sha256"]}
    return outputs, AcceptedIndexes(job.run_root, **pinned), RetrievalCore(job.run_root.parent, job.run_id, **pinned)


def test_the_file_list_and_the_source_counts_name_the_same_files(tmp_path):
    _write(tmp_path, {
        "src/names.cpp": CPP.encode("utf-16"), "src/plain.cpp": CPP.encode(), "app/auth.py": _big_endian(PYTHON),
        "app/Login.vb": VB.encode("utf-16"), "app/app.rc": RC.encode("utf-16"), "notes.txt": _big_endian("A note\n"),
        # Recognised source that is not text in any supported encoding.
        "src/zeros.cpp": b"int x;\x00\x01\xe9", "src/odd.cpp": b"\xff\xfei\x00n",
        "src/utf-32.cpp": "int x;\n".encode("utf-32"),
        # Other binaries, one of them with a UTF-16 mark.
        "data.bin": b"\x00\x01", "marked.bin": b"\xff\xfe\x00\x00\x01\x00",
    })
    result = inventory(tmp_path)
    files = {item["path"]: item for item in result["files"]}

    assert set(files) == {"src/names.cpp", "src/plain.cpp", "app/auth.py", "app/Login.vb", "app/app.rc", "notes.txt"}
    assert {path for path, item in files.items() if item.get("encoding") == "utf-16"} == set(files) - {"src/plain.cpp"}
    assert "encoding" not in files["src/plain.cpp"]
    assert {path for path, item in files.items() if item["language"]} == {
        item["path"] for item in result["source_metrics"]}

    unread = {"src/zeros.cpp", "src/odd.cpp", "src/utf-32.cpp"}
    assert sorted(result["gaps"], key=lambda gap: gap["path"]) == [
        {"path": path, "reason": "binary_source_file"} for path in sorted(unread)]
    assert {gap["path"] for gap in result["source_metric_gaps"]} == unread
    assert {item["path"] for item in result["artifact_candidates"]} == unread | {"data.bin", "marked.bin"}


def test_a_utf_16_character_cut_by_the_sample_does_not_make_the_file_binary(tmp_path):
    # The first 8192 bytes end between the two halves of a character outside the basic plane.
    text = "/" * ((8192 - 4) // 2) + "\U0001f600" * 4 + "\n"
    _write(tmp_path, {"src/long.cpp": text.encode("utf-16")})
    result = inventory(tmp_path)
    assert [item["path"] for item in result["files"]] == ["src/long.cpp"] and result["gaps"] == []


def test_utf_16_files_reach_tagging_the_symbol_index_and_the_reviewer(tmp_path):
    files = {"src/names.cpp": CPP.encode("utf-16"), "app/Login.vb": VB.encode("utf-16"),
             "app/app.rc": RC.encode("utf-16"), "app/auth.py": _big_endian(PYTHON)}
    texts = {"src/names.cpp": CPP, "app/Login.vb": VB, "app/app.rc": RC, "app/auth.py": PYTHON}
    outputs, indexes, core = _accepted_catalog(tmp_path, files)

    rows = {row["location"]["path"]: row["identity"]
            for row in core.find(indexes=["source"], kind="source_file", limit=50)["results"]}
    assert set(rows) == set(files)
    for path, text in texts.items():
        excerpt = core.read_excerpt(identity=rows[path], context_lines=0)
        assert excerpt["coverage_gaps"] == []
        assert excerpt["results"][0]["excerpt_end_line"] == len(text.splitlines())
        located, missing = core.read_source_lines(identity=rows[path])
        assert missing is None
        # The byte order mark stays on line 1, as in a UTF-8 file that has one.
        assert list(located["lines"]) == ("\ufeff" + text).splitlines()

    [symbol] = [row["location"] for row in core.find(indexes=["analysis"], kind="symbol", limit=50)["results"]
                if row["name"] == "copy_name"]
    assert (symbol["path"], symbol["start_line"]) == ("src/names.cpp", 4)
    line = files["src/names.cpp"][symbol["start_byte"]:symbol["end_byte"]].decode("utf-16-le")
    assert line.rstrip("\r\n") == CPP.splitlines()[3]

    _scopes, records, gaps, _document = collect(indexes)
    assert not [gap for gap in gaps if "decod" in str(gap) or "encod" in str(gap)]
    tagged = {(record["tag"], item["path"], item["span"]["start_line"]): item["location"]
              for record in records for item in record["evidence"] if item.get("span")}
    # Both patterns are on line 1, right after the byte order mark.
    crypto = tagged["role:crypto", "src/names.cpp", 1]
    assert files["src/names.cpp"][crypto["start_byte"]:crypto["end_byte"]].decode("utf-16") == CPP.splitlines()[0]
    assert ("role:auth", "app/auth.py", 1) in tagged


@pytest.mark.parametrize("encode", [lambda text: text.encode("utf-16"), _big_endian], ids=["little", "big"])
def test_document_records_of_a_utf_16_file_point_at_their_own_lines(tmp_path, monkeypatch, encode):
    text = "# Entry\r\nCaf\u00e9 \U0001f600 \u0a0d\r\n# Exit\r\nlast"
    raw = encode(text)
    builders = capture_indexes(monkeypatch)
    unit = context(tmp_path, INDEX_UNITS[3])
    unit.outputs[PARTITION] = partition([source(unit, "docs/architecture.md", raw, None)])
    handler(unit.unit_id)(unit)

    lines = ("\ufeff" + text).splitlines(keepends=True)
    encoding = "utf-16-le" if raw.startswith(b"\xff\xfe") else "utf-16-be"
    located = [entity.location for entity in builders[0].entities]
    assert {(item.start_line, item.end_line) for item in located} == {(1, 1), (3, 3), (1, 2), (3, 4)}
    for item in located:
        assert raw[item.start_byte:item.end_byte].decode(encoding) == "".join(
            lines[item.start_line - 1:item.end_line])


def test_a_form_feed_in_a_document_does_not_stop_the_catalog(tmp_path, monkeypatch):
    raw = b"# Entry\nfirst\n\x0c\n# Exit\nlast\n"
    builders = capture_indexes(monkeypatch)
    unit = context(tmp_path, INDEX_UNITS[3])
    unit.outputs[PARTITION] = partition([source(unit, "docs/architecture.md", raw, None)])
    handler(unit.unit_id)(unit)
    chunks = [raw[entity.location.start_byte:entity.location.end_byte] for entity in builders[0].entities
              if entity.payload["subtype"] == "text_chunk"]
    assert chunks == [b"# Entry\nfirst\n\x0c\n", b"# Exit\nlast\n"]


def _build_facts(tmp_path: Path, encoding: str):
    def text(value: str) -> bytes:
        return value.replace("\n", "\r\n").encode(encoding)

    outputs, _indexes, _core = _accepted_catalog(tmp_path, {
        "a/CMakeLists.txt": text("cmake_minimum_required(VERSION 3.20)\nproject(demo CXX)\nadd_executable(demo main.cpp)\n"),
        "a/main.cpp": b"int main(){return 0;}\n",
        "b/app.vcxproj": text('<?xml version="1.0"?>\n<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">'
                              '<ItemGroup><ClCompile Include="m.cpp"/></ItemGroup></Project>\n'),
        "b/m.cpp": b"int main(){return 0;}\n",
        "c/package.json": text('{"name":"web","dependencies":{"left":"^1"}}\n'), "c/i.js": b"function f(){}\n",
        "d/go.mod": text("module x\ngo 1.21\n"), "d/m.go": b"package main\nfunc main() {}\n",
    })
    units = outputs[SYSTEMS]["build_units"]
    return (
        sorted((unit["build_system"], unit["root"], str(unit.get("build_points")), unit["source_resolution"])
               for unit in units),
        sorted(item["name"] for item in outputs[DEPENDENCIES]["dependencies"]),
        sorted((item["root"], str(item.get("name"))) for item in outputs[COMPONENTS]["components"]),
        sorted(str(gap) for unit_id in (SYSTEMS, DEPENDENCIES, COMPONENTS) for gap in outputs[unit_id].get("gaps", ())),
    )


def test_utf_16_build_descriptors_give_the_same_build_units_and_dependencies(tmp_path):
    expected = _build_facts(tmp_path / "utf-8", "utf-8")
    assert {row[:2] for row in expected[0]} >= {("cmake", "a"), ("msbuild", "b"), ("go", "d")}
    assert "left" in expected[1]
    assert _build_facts(tmp_path / "utf-16", "utf-16") == expected


def _views(base: Path, encodings: dict[str, str]) -> dict[tuple[str, str], str]:
    built = build_accepted_index_set(base, encodings=encodings)
    assembly = assemble_packages(accept_manifest(built.run_root), PackageSettings())
    manifest = publish_packages(assembly, base / "out/jobs/job_inference_security_review/default/attempt_0001"
                                                 "/out/review_packages/assembly")
    core = RetrievalCore(built.runs_dir, built.run_id)
    return {
        (package.kind, package.partition_key): re.sub("[0-9a-f]{16,}", "HASH", json.dumps(build_view(
            resolve_package_document(manifest.parent / "packages" / f"{package.package_id}.json"),
            core, ViewLimits()).document, ensure_ascii=False, sort_keys=True))
        for package in assembly.packages}


def test_review_packages_show_utf_16_source_as_they_show_utf_8_source(tmp_path):
    plain = _views(tmp_path / "utf-8", {})
    wide = _views(tmp_path / "utf-16", {"native/src/parse.c": "utf-16", "native/src/io.c": "utf-16"})
    assert any("strcpy" in text for text in plain.values())
    assert any("\ufeff" in text for text in wide.values())  # The packages did read the UTF-16 files.
    assert {key: text.replace("\ufeff", "") for key, text in wide.items()} == plain


def test_a_run_from_before_the_change_keeps_its_accepted_catalog(tmp_path, monkeypatch):
    runner = _make_runner(tmp_path)
    target = tmp_path / "target"
    _write(target, {"a.py": b"x = 1\n"})
    snapshot = "target-sha256:" + "5" * 64
    fingerprint = catalog.index_fingerprint
    pairs = []

    def earlier(**identity):
        current = fingerprint(**identity)
        pairs.append((fingerprint(**{**identity, "parser_identity": "catalog-parser/4"}), current))
        return pairs[-1][0]

    monkeypatch.setattr(catalog, "index_fingerprint", earlier)
    result = runner.run(catalog.build_job(), target_root=target, source_fingerprint=snapshot)
    monkeypatch.undo()
    assert pairs and all(old != new for old, new in pairs)  # A new run does not reuse the earlier indexes.

    [decision] = ResumePlanner(runner.config, runner.runs.resolve(result["run_id"]), (catalog.build_job(),), snapshot,
                               target_root=target).plan(emit_event=False)
    assert (decision.job_id, decision.action, decision.attempt_id) == ("job_target_catalog", "REUSE", "attempt_0001")


def test_source_file_offsets_match_the_text_of_the_file():
    raw = CPP.encode("utf-16")
    located = SourceFile.from_bytes(raw)
    lines = ("\ufeff" + CPP).splitlines()
    assert located.line_count == len(lines) + 1
    for number, line in enumerate(lines, 1):
        start = located.offset(number, 1)
        assert raw[start:located.line_end(number)].decode("utf-16-le") == line + "\r"
