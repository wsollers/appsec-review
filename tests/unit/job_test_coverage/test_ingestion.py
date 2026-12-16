"""Unit tests for coverage format detection, path binding, and bounded receipt ingestion."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from appsec_review.jobs.job_test_coverage import (
    CoverageBounds,
    bind_coverage_paths,
    ingest_coverage_artifacts,
    parse_coverage,
)
from appsec_review.jobs.job_test_coverage.job import CoverageIntegrityError, _format, _normalize_report_path
from appsec_review.storage import file_sha256


def _artifact(
    run_root: Path,
    relative: str,
    data: bytes,
    *,
    kind: str = "test-coverage",
    artifact_origin: str = "build-output",
) -> dict[str, object]:
    path = run_root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return {
        "path": relative,
        "workspace_path": Path(relative).name,
        "sha256": file_sha256(path),
        "size_bytes": len(data),
        "kind": kind,
        "artifact_origin": artifact_origin,
    }


def test_coverage_bounds_validate_positive_limits_and_mapping_overrides() -> None:
    with pytest.raises(ValueError, match="must be positive"):
        CoverageBounds(max_artifacts=0)
    bounds = CoverageBounds.from_mapping({"max_artifacts": 4, "ignored": 99})
    assert bounds.max_artifacts == 4 and bounds.max_path_candidates == 20


@pytest.mark.parametrize(("label", "payload", "expected"), [
    ("coverage.info", b"anything", "lcov"),
    ("report.txt", b"TN:\nSF:a.c\n", "lcov"),
    ("out.json", b"{not-json", "llvm"),
    ("out.dat", b"{not-json", None),
    ("out.dat", json.dumps({"type": "llvm.coverage.json.export", "data": []}).encode(), "llvm"),
    ("out.json", b'{"hello": 1}', None),
    ("cov.xml", b"<?xml version='1.0'?><coverage/>", "cobertura"),
    ("jacocoTestReport.xml", b"<report name='x'/>", "jacoco"),
    ("other.xml", b"<report name='jacoco'/>", "jacoco"),
    ("unknown.bin", b"\x00\x01\x02", None),
])
def test_format_detection_handles_extensions_and_content_prefixes(
    label: str, payload: bytes, expected: str | None,
) -> None:
    assert _format(label, payload) == expected


def test_normalize_report_path_strips_file_scheme_and_windows_drive() -> None:
    assert _normalize_report_path("C:\\repo\\src\\main.c") == "repo/src/main.c"
    assert _normalize_report_path("file:///repo/src/main.c") == "repo/src/main.c"


def test_path_binding_uses_catalog_hash_and_preserves_unknown_ambiguity_and_truncation() -> None:
    document = parse_coverage(
        b"""SF:/agent/work/src/a.c
DA:1,1
end_of_record
SF:generated/missing.c
DA:1,0
end_of_record
SF:a.c
DA:1,1
end_of_record
""",
        "lcov",
    )
    catalog = {"src/a.c": "1" * 64, "other/a.c": "2" * 64, "third/a.c": "3" * 64}
    rows, gaps = bind_coverage_paths(document, catalog, max_path_candidates=2)
    by_producer = {row["producer_path"]: row for row in rows}
    assert by_producer["/agent/work/src/a.c"]["path"] == "src/a.c"
    assert by_producer["/agent/work/src/a.c"]["binding"] == "unique-suffix"
    assert by_producer["/agent/work/src/a.c"]["file_sha256"] == "1" * 64
    assert by_producer["generated/missing.c"]["binding"] == "unresolved"
    assert by_producer["a.c"]["binding"] == "ambiguous"
    assert by_producer["a.c"]["binding_candidates"] == ["other/a.c", "src/a.c"]
    assert {gap.split(":", 1)[0] for gap in gaps} == {
        "unresolved_source_path",
        "ambiguous_source_path",
        "path_candidate_truncation",
    }


def test_path_binding_resolves_project_root_both_prefixed_and_relative() -> None:
    document = parse_coverage(
        b"SF:src/Main.java\nDA:1,1\nend_of_record\nSF:projects/java/case-016/Local.java\nDA:1,1\nend_of_record\n",
        "lcov",
    )
    catalog = {
        "projects/java/case-016/src/Main.java": "1" * 64,
        "projects/java/case-020/src/Main.java": "2" * 64,
        "Local.java": "3" * 64,
    }
    rows, gaps = bind_coverage_paths(document, catalog, build_root="projects/java/case-016")
    assert gaps == []
    assert [row["path"] for row in rows] == ["Local.java", "projects/java/case-016/src/Main.java"]
    assert all(row["binding"] == "exact" for row in rows)


def test_ingestion_aggregates_bounds_truncation_overlap_and_family_filtering(tmp_path: Path) -> None:
    good_one = _artifact(
        tmp_path,
        "data/build/u/coverage/one.info",
        b"SF:src/a.c\nDA:1,1\nDA:2,0\nSF:dup.c\nDA:1,1\nSF:src/b.c\nDA:1,1\nend_of_record\n",
        artifact_origin="accepted-input",
    )
    overlap = _artifact(
        tmp_path,
        "data/build/u/coverage/two.info",
        b"SF:src/a.c\nDA:1,1\nend_of_record\n",
    )
    malformed = _artifact(tmp_path, "data/build/u/coverage/cobertura.xml", b"<coverage>")
    too_large = _artifact(tmp_path, "data/build/u/coverage/large.lcov", b"SF:a\n" * 30)
    unsupported = _artifact(tmp_path, "data/build/u/coverage/coverage.dat", b"binary-ish")
    extra_truncated = _artifact(tmp_path, "data/build/u/coverage/extra.info", b"SF:src/a.c\nDA:1,1\n")
    non_coverage = _artifact(tmp_path, "data/build/u/bin/app", b"\x7fELF", kind="executable")

    receipts = [
        {
            "build_unit_id": "u",
            "family": "native",
            "root": ".",
            "terminal_status": "SUCCEEDED",
            "artifacts": [good_one, overlap, malformed, too_large, unsupported, extra_truncated, non_coverage],
        },
        {
            "build_unit_id": "empty-applicable",
            "family": "native",
            "root": ".",
            "terminal_status": "COMPLETED_WITH_GAPS",
            "artifacts": [],
        },
        {
            "build_unit_id": "failed-non-applicable",
            "family": "native",
            "root": ".",
            "terminal_status": "FAILED",
            "artifacts": [],
        },
        {
            "build_unit_id": "blocked-upstream",
            "family": "native",
            "root": ".",
            "terminal_status": "BLOCKED",
            "artifacts": [],
        },
        {
            "build_unit_id": "filtered-family",
            "family": "python",
            "root": ".",
            "terminal_status": "SUCCEEDED",
            "artifacts": [],
        },
    ]
    output = ingest_coverage_artifacts(
        tmp_path,
        receipts,
        {"src/a.c": "a" * 64, "src/b.c": "b" * 64, "x/dup.c": "c" * 64, "y/dup.c": "d" * 64},
        bounds=CoverageBounds(
            max_artifacts=5,
            max_artifact_bytes=120,
            max_rows_per_artifact=20,
            max_files_per_artifact=2,
            max_path_candidates=2,
        ),
        applicable_families=("native",),
    )
    by_unit = {item["build_unit_id"]: item for item in output["units"]}
    assert set(by_unit) == {"blocked-upstream", "empty-applicable", "failed-non-applicable", "u"}
    unit = by_unit["u"]
    assert unit["coverage_state"] == "partial"
    assert unit["totals"]["lines_total"] == 3 and unit["totals"]["lines_covered"] == 2
    assert unit["files"][0]["binding"] == "ambiguous" and unit["files"][0]["file_sha256"] is None
    assert unit["files"][1]["file_sha256"] == "a" * 64
    assert unit["files"][1]["artifact_origin"] == "accepted-input"
    gap_text = "\n".join(unit["gaps"])
    for expected in (
        "artifact_count_truncation",
        "coverage_file_truncation",
        "overlapping_coverage_reports",
        "malformed_coverage",
        "artifact_byte_bound",
        "unsupported_coverage_format",
    ):
        assert expected in gap_text
    assert by_unit["empty-applicable"]["coverage_state"] == "unavailable"
    assert any("missing_applicable_coverage" in gap for gap in by_unit["empty-applicable"]["gaps"])
    assert by_unit["failed-non-applicable"]["coverage_state"] == "unavailable"
    assert any("upstream_build_unavailable: accepted build receipt status is FAILED" in gap
               for gap in by_unit["failed-non-applicable"]["gaps"])
    assert by_unit["blocked-upstream"]["coverage_state"] == "unavailable"
    assert any("upstream_build_unavailable: accepted build receipt status is BLOCKED" in gap
               for gap in by_unit["blocked-upstream"]["gaps"])


def test_ingestion_enforces_artifact_origin_and_custody(tmp_path: Path) -> None:
    run_root = tmp_path / "run"
    run_root.mkdir()
    artifact = _artifact(
        run_root,
        "data/build/u/coverage/lcov.info",
        b"SF:src/a.c\nDA:1,1\nend_of_record\n",
    )
    with pytest.raises(CoverageIntegrityError, match="invalid artifact origin"):
        ingest_coverage_artifacts(
            run_root,
            [{
                "build_unit_id": "u",
                "family": "native",
                "root": ".",
                "terminal_status": "SUCCEEDED",
                "artifacts": [{**artifact, "artifact_origin": "untrusted"}],
            }],
            {"src/a.c": "a" * 64},
        )

    outside = tmp_path / "outside.info"
    outside.write_bytes(b"SF:src/a.c\nDA:1,1\nend_of_record\n")
    with pytest.raises(CoverageIntegrityError, match="unavailable or outside the run"):
        ingest_coverage_artifacts(
            run_root,
            [{
                "build_unit_id": "u",
                "family": "native",
                "root": ".",
                "terminal_status": "SUCCEEDED",
                "artifacts": [{**artifact, "path": "../outside.info"}],
            }],
            {"src/a.c": "a" * 64},
        )

    link = run_root / "data/build/u/coverage/link.info"
    link.symlink_to(outside)
    with pytest.raises(CoverageIntegrityError, match="unavailable or outside the run"):
        ingest_coverage_artifacts(
            run_root,
            [{
                "build_unit_id": "u",
                "family": "native",
                "root": ".",
                "terminal_status": "SUCCEEDED",
                "artifacts": [{**artifact, "path": "data/build/u/coverage/link.info"}],
            }],
            {"src/a.c": "a" * 64},
        )

    with pytest.raises(CoverageIntegrityError, match="identity changed"):
        ingest_coverage_artifacts(
            run_root,
            [{
                "build_unit_id": "u",
                "family": "native",
                "root": ".",
                "terminal_status": "SUCCEEDED",
                "artifacts": [{**artifact, "sha256": "0" * 64}],
            }],
            {"src/a.c": "a" * 64},
        )

    clean = ingest_coverage_artifacts(
        run_root,
        [{
            "build_unit_id": "u",
            "family": "native",
            "root": ".",
            "terminal_status": "SUCCEEDED",
            "artifacts": [artifact],
        }],
        {"src/a.c": "a" * 64},
    )
    assert clean["units"][0]["coverage_state"] == "complete"




@pytest.mark.parametrize(("name", "payload"), [
    ("coverage.json", b'{"type":"llvm.coverage.json.export","data":[{"files":[{"filename":"a.c","summary":{"lines":{"count":1e309}}}]}]}'),
    ("coverage.json", b'{"type":"llvm.coverage.json.export","data":[{"files":[{"filename":"a.c","summary":{"lines":{"count":-0.5}}}]}]}'),
    ("coverage.xml", b'<coverage><class filename="a.c"><line number="1" hits="1" branch="true"/></class></coverage>'),
    ("lcov.info", b"FN:1,ghost\nFNDA:1,ghost\nSF:a.c\nDA:1,1\n"),
    ("jacoco.xml", b'<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd" [<!ENTITY forbidden "1">]><report name="jacoco"><package name="p"><sourcefile name="A.java"><counter type="LINE" missed="0" covered="1"/></sourcefile></package></report>'),
    ("coverage.json", b'{"type":"llvm.coverage.json.export","data":[{"files":[{"filename":"a.c","summary":{"lines":{"count":' + b"9" * 5000 + b'}}}]}]}'),
    ("coverage.json", b'{"type":"llvm.coverage.json.export","data":' + b"[" * 10000 + b"]" * 10000 + b"}"),
    ("coverage.xml", b'<coverage><class filename="a.c"><line number="1" hits="0" branch="true" condition-coverage="0% (0/2)"/></class><class filename="a.c"><line number="1" hits="1" branch="true" condition-coverage="100% (2/2)"/></class></coverage>'),
    ("coverage.xml", b'<coverage><class name="A" filename="a.c"><line number="1" hits="1" branch="true" condition-coverage="50% (1/2)"/></class><class name="A" filename="a.c"><line number="1" hits="1" branch="true" condition-coverage="50% (1/2)"/></class></coverage>'),
], ids=["overflow", "fraction", "unknown-branches", "orphan-function", "jacoco-doctype-policy",
        "oversized-json-integer", "json-depth", "unidentified-class-branches", "duplicate-partial-branches"])
def test_malformed_report_is_a_gap_not_zero_and_other_reports_survive(
    tmp_path: Path, name: str, payload: bytes,
) -> None:
    bad = _artifact(tmp_path, f"data/bad/{name}", payload)
    receipt = {"build_unit_id": "u1", "family": "native", "terminal_status": "SUCCEEDED",
               "artifacts": [bad]}
    unavailable = ingest_coverage_artifacts(tmp_path, [receipt], {"a.c": "1" * 64})
    unit = unavailable["units"][0]
    assert unit["coverage_state"] == "unavailable"
    assert unit["totals"]["lines_rate"] is None
    assert unit["files"] == []
    assert len(unit["gaps"]) == 1 and unit["gaps"][0].startswith("malformed_coverage:")
    if payload.startswith(b'{"type":"llvm.coverage.json.export","data":[[['):
        assert "recursion" in unit["gaps"][0]
    good = _artifact(tmp_path, "data/good/lcov.info", b"SF:a.c\nDA:1,0\nend_of_record\n")
    receipt["artifacts"] = [bad, good]
    partial = ingest_coverage_artifacts(tmp_path, [receipt], {"a.c": "1" * 64})["units"][0]
    assert partial["coverage_state"] == "partial"
    assert partial["totals"]["lines_rate"] == 0.0
    assert len(partial["files"]) == 1
    assert partial["files"][0]["artifact_sha256"] == good["sha256"]
    assert partial["gaps"] == unit["gaps"]
    assert (tmp_path / bad["path"]).read_bytes() == payload
    assert file_sha256(tmp_path / bad["path"]) == bad["sha256"]



@pytest.mark.parametrize("declaration", [
    b'<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd" []>',
    b'<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd" [<!ENTITY x "expanded">]>',
    b'<!DOCTYPE report [<!ENTITY % x SYSTEM "file:///not-allowed">%x;]>',
    b'<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "https://invalid.example/report.dtd">',
    b'<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "file:///not-allowed/report.dtd">',
    b'<!DOCTYPE report PUBLIC "-//UNKNOWN//DTD Report 1.1//EN" "report.dtd">',
    b'<!DOCTYPE report SYSTEM "report.dtd">',
    b'<!DOCTYPE coverage PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd">',
    b'<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd"'
    b'<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd">',
    b'<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd">'
    b'<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd">',
    b'<!ENTITY x "expanded">',
], ids=["empty-subset", "internal-entity", "parameter-entity", "external-url", "external-file", "unknown-public",
        "system-only", "wrong-root", "malformed", "duplicate-doctype", "bare-entity"])
def test_unknown_jacoco_declarations_remain_artifact_scoped_gaps(tmp_path, declaration):
    bad_payload = declaration + (
        b'<report name="jacoco"><package name=""><sourcefile name="a.c">'
        b'<counter type="LINE" missed="0" covered="1"/></sourcefile></package></report>')
    bad = _artifact(tmp_path, "data/bad/jacoco.xml", bad_payload)
    good = _artifact(tmp_path, "data/good/lcov.info", b"SF:a.c\nDA:1,0\nend_of_record\n")
    result = ingest_coverage_artifacts(tmp_path, [{
        "build_unit_id": "u1", "family": "native", "terminal_status": "SUCCEEDED",
        "artifacts": [bad, good],
    }], {"a.c": "1" * 64})
    unit = result["units"][0]
    assert unit["coverage_state"] == "partial"
    assert unit["totals"]["lines_rate"] == 0.0
    assert len(unit["files"]) == 1 and unit["files"][0]["artifact_sha256"] == good["sha256"]
    assert len(unit["gaps"]) == 1 and unit["gaps"][0].startswith("malformed_coverage:")
    assert (tmp_path / bad["path"]).read_bytes() == bad_payload
    assert file_sha256(tmp_path / bad["path"]) == bad["sha256"]



@pytest.mark.parametrize("records", [
    b"FN:-1,3,f\nFNDA:1,f\n",
    b"FN:1.5,3,f\nFNDA:1,f\n",
    b"FN:1,-3,f\nFNDA:1,f\n",
    b"FN:1,3.5,f\nFNDA:1,f\n",
    b"FN:3,1,f\nFNDA:1,f\n",
    b"FN:1,3,\nFNDA:1,f\n",
    b"FN:1,3,f\nFNDA:-1,f\n",
    b"FN:1," + b"9" * 5000 + b",f\nFNDA:1,f\n",
], ids=["negative-start", "fractional-start", "negative-end", "fractional-end",
        "reversed-range", "missing-name", "negative-hits", "large-end"])
def test_lcov_fn_malformed_ranges_remain_artifact_gaps(tmp_path, records):
    payload = b"SF:a.c\n" + records + b"DA:1,1\nend_of_record\n"
    bad = _artifact(tmp_path, "data/bad/lcov.info", payload)
    good = _artifact(tmp_path, "data/good/lcov.info", b"SF:a.c\nFN:1,f\nFNDA:0,f\nDA:1,0\nend_of_record\n")
    receipt = {"build_unit_id": "u1", "family": "native", "terminal_status": "SUCCEEDED", "artifacts": [bad]}
    unavailable = ingest_coverage_artifacts(tmp_path, [receipt], {"a.c": "1" * 64})["units"][0]
    assert unavailable["coverage_state"] == "unavailable" and unavailable["files"] == []
    assert unavailable["totals"]["functions_rate"] is None
    assert len(unavailable["gaps"]) == 1 and unavailable["gaps"][0].startswith("malformed_coverage:")
    receipt["artifacts"].append(good)
    partial = ingest_coverage_artifacts(tmp_path, [receipt], {"a.c": "1" * 64})["units"][0]
    assert partial["coverage_state"] == "partial" and partial["gaps"] == unavailable["gaps"]
    assert (partial["totals"]["functions_total"], partial["totals"]["functions_covered"]) == (1, 0)
    assert partial["totals"]["functions_rate"] == 0.0
    assert len(partial["files"]) == 1 and partial["files"][0]["artifact_sha256"] == good["sha256"]
    assert (tmp_path / bad["path"]).read_bytes() == payload
    assert file_sha256(tmp_path / bad["path"]) == bad["sha256"]


def _reference_bind_coverage_paths(
    document,
    catalog_hashes: dict[str, str],
    *,
    build_root: str = ".",
    max_path_candidates: int = 20,
) -> tuple[list[dict[str, object]], list[str]]:
    rows: list[dict[str, object]] = []
    gaps: list[str] = []
    catalog = sorted(catalog_hashes)
    normalized_root = "" if build_root in {"", "."} else build_root.strip("/").replace("\\", "/")
    for item in document.files:
        normalized = _normalize_report_path(item.source_path)
        direct = [normalized]
        if normalized_root:
            if normalized.startswith(normalized_root + "/"):
                direct.append(normalized[len(normalized_root) + 1:])
            else:
                direct.append(f"{normalized_root}/{normalized}")
        exact = [path for path in direct if path in catalog_hashes]
        matches = sorted(set(exact or [
            path for path in catalog
            if normalized == path or normalized.endswith("/" + path) or path.endswith("/" + normalized)
        ]))
        row = {
            "producer_path": item.source_path,
            "normalized_path": normalized,
            "format": document.format,
            "totals": item.totals.as_dict(),
        }
        if len(matches) == 1:
            rows.append({
                **row,
                "path": matches[0],
                "file_sha256": catalog_hashes[matches[0]],
                "binding": "exact" if matches[0] in exact else "unique-suffix",
                "binding_candidates": matches,
            })
        elif not matches:
            rows.append({**row, "path": None, "file_sha256": None, "binding": "unresolved", "binding_candidates": []})
            gaps.append(f"unresolved_source_path: {item.source_path}")
        else:
            retained = matches[:max_path_candidates]
            rows.append({
                **row,
                "path": None,
                "file_sha256": None,
                "binding": "ambiguous",
                "binding_candidates": retained,
            })
            gaps.append(f"ambiguous_source_path: {item.source_path} matched {len(matches)} catalog paths")
            if len(matches) > max_path_candidates:
                gaps.append(
                    f"path_candidate_truncation: {item.source_path} retained {max_path_candidates} of {len(matches)}"
                )
    return rows, gaps


def test_suffix_binding_indexes_catalog_once_and_skips_unrelated_candidates_on_misses(tmp_path: Path) -> None:
    from collections.abc import Mapping

    stats = {"candidate_visits": 0, "catalog_iterations": 0}

    class _TrackedPath(str):
        def endswith(self, suffix, *args) -> bool:  # type: ignore[override]
            stats["candidate_visits"] += 1
            return super().endswith(suffix, *args)

    class _CountingCatalog(Mapping[str, str]):
        def __init__(self, raw: dict[str, str]) -> None:
            self._data = {_TrackedPath(k): v for k, v in raw.items()}

        def __getitem__(self, key: str) -> str:
            return self._data[key]

        def __iter__(self):
            stats["catalog_iterations"] += 1
            return iter(self._data)

        def __len__(self) -> int:
            return len(self._data)

        def __contains__(self, key: object) -> bool:
            return key in self._data

    plain_catalog: dict[str, str] = {
        f"unrelated/pkg_{idx // 20:03d}/mod_{idx % 20:02d}/file_{idx:04d}.c": f"{idx + 1:064x}"
        for idx in range(2000)
    }
    special_entries = {
        "src/core/exact_hit.c": "a" * 64,
        "projects/alpha/src/rel_hit.c": "b" * 64,
        "projects/beta/src/rel_hit.c": "c" * 64,
        "root_local.c": "d" * 64,
        "ambig_exact.c": "e" * 64,
        "projects/alpha/ambig_exact.c": "f" * 64,
        "services/payment/internal/ledger_a.c": "11" * 32,
        "services/auth/session_b.c": "22" * 32,
        "services/auth/win_b.c": "33" * 32,
        "outer/sub/both_dirs.c": "44" * 32,
        "both_dirs.c": "55" * 32,
        **{f"dup_zone/z_{k:02d}/hot_dup.c": f"{9000 + k:064x}" for k in range(11)},
    }
    plain_catalog.update(special_entries)
    tracked_catalog = _CountingCatalog(plain_catalog)

    miss_lines = [f"SF:generated/no_such_{m:03d}.c\nDA:1,0\nend_of_record\n" for m in range(60)]
    miss_lines.extend(f"SF:nonexistent_dir/file_{m:04d}.c\nDA:1,0\nend_of_record\n" for m in range(20))
    miss_doc = parse_coverage("".join(miss_lines).encode("utf-8"), "lcov")

    miss_rows, miss_gaps = bind_coverage_paths(miss_doc, tracked_catalog, max_path_candidates=4)
    expected_miss_rows, expected_miss_gaps = _reference_bind_coverage_paths(
        miss_doc, plain_catalog, max_path_candidates=4
    )
    assert (miss_rows, miss_gaps) == (expected_miss_rows, expected_miss_gaps)
    unknown_miss_visits = stats["candidate_visits"]

    stats["candidate_visits"] = 0
    stats["catalog_iterations"] = 0

    def _lcov(paths: list[str]) -> bytes:
        return "".join(f"SF:{p}\nDA:1,1\nDA:2,0\nend_of_record\n" for p in paths).encode("utf-8")

    art_alpha_1 = _artifact(
        tmp_path,
        "data/build/alpha/cov1.info",
        _lcov([
            "src/rel_hit.c",
            "projects/alpha/root_local.c",
            "ambig_exact.c",
            "internal/ledger_a.c",
            "/runner/work/build/services/auth/session_b.c",
            *[f"missing/alpha1_{i:02d}.c" for i in range(15)],
        ]),
    )
    art_alpha_2 = _artifact(
        tmp_path,
        "data/build/alpha/cov2.info",
        _lcov([
            "sub/both_dirs.c",
            "hot_dup.c",
            "C:\\agent\\work\\repo\\services\\auth\\win_b.c",
            *[f"missing/alpha2_{i:02d}.c" for i in range(15)],
        ]),
    )
    art_root_1 = _artifact(
        tmp_path,
        "data/build/root/cov1.info",
        _lcov([
            "src/core/exact_hit.c",
            "ledger_a.c",
            "file:///ci/workspace/services/auth/session_b.c",
            *[f"missing/root1_{i:02d}.c" for i in range(15)],
        ]),
    )
    art_root_2 = _artifact(
        tmp_path,
        "data/build/root/cov2.info",
        _lcov([
            "hot_dup.c",
            "wrong_parent/file_0042.c",
            *[f"missing/root2_{i:02d}.c" for i in range(15)],
        ]),
    )
    receipts = [
        {
            "build_unit_id": "bu-alpha",
            "family": "native",
            "root": "projects/alpha",
            "terminal_status": "SUCCEEDED",
            "artifacts": [art_alpha_1, art_alpha_2],
        },
        {
            "build_unit_id": "bu-root",
            "family": "native",
            "root": ".",
            "terminal_status": "SUCCEEDED",
            "artifacts": [art_root_1, art_root_2],
        },
    ]
    bounds = CoverageBounds(max_path_candidates=4)
    actual_ingested = ingest_coverage_artifacts(tmp_path, receipts, tracked_catalog, bounds=bounds)
    expected_ingested = ingest_coverage_artifacts(tmp_path, receipts, plain_catalog, bounds=bounds)
    assert actual_ingested == expected_ingested

    alpha_files = {row["producer_path"]: row for row in actual_ingested["units"][0]["files"]}
    assert alpha_files["src/rel_hit.c"]["binding"] == "exact"
    assert alpha_files["src/rel_hit.c"]["path"] == "projects/alpha/src/rel_hit.c"
    assert alpha_files["src/rel_hit.c"]["file_sha256"] == "b" * 64
    assert alpha_files["projects/alpha/root_local.c"]["binding"] == "exact"
    assert alpha_files["projects/alpha/root_local.c"]["path"] == "root_local.c"
    assert alpha_files["projects/alpha/root_local.c"]["file_sha256"] == "d" * 64
    assert alpha_files["ambig_exact.c"]["binding"] == "ambiguous"
    assert alpha_files["ambig_exact.c"]["binding_candidates"] == ["ambig_exact.c", "projects/alpha/ambig_exact.c"]
    assert alpha_files["internal/ledger_a.c"]["binding"] == "unique-suffix"
    assert alpha_files["internal/ledger_a.c"]["file_sha256"] == "11" * 32
    assert alpha_files["/runner/work/build/services/auth/session_b.c"]["binding"] == "unique-suffix"
    assert alpha_files["/runner/work/build/services/auth/session_b.c"]["file_sha256"] == "22" * 32
    assert alpha_files["sub/both_dirs.c"]["binding"] == "ambiguous"
    assert alpha_files["sub/both_dirs.c"]["binding_candidates"] == ["both_dirs.c", "outer/sub/both_dirs.c"]
    assert alpha_files["hot_dup.c"]["binding"] == "ambiguous"
    assert alpha_files["hot_dup.c"]["binding_candidates"] == [f"dup_zone/z_{k:02d}/hot_dup.c" for k in range(4)]
    assert "ambiguous_source_path: hot_dup.c matched 11 catalog paths" in actual_ingested["units"][0]["gaps"]
    assert "path_candidate_truncation: hot_dup.c retained 4 of 11" in actual_ingested["units"][0]["gaps"]

    assert unknown_miss_visits == 0
    assert stats["catalog_iterations"] == 1
    assert stats["candidate_visits"] == 0

    exact_only_doc = parse_coverage(b"SF:src/core/exact_hit.c\nDA:1,1\nend_of_record\n", "lcov")
    assert bind_coverage_paths(exact_only_doc, tracked_catalog) == _reference_bind_coverage_paths(
        exact_only_doc, plain_catalog
    )
    assert stats["catalog_iterations"] == 1

    ambig_one_doc = parse_coverage(b"SF:hot_dup.c\nDA:1,1\nend_of_record\n", "lcov")
    assert bind_coverage_paths(
        ambig_one_doc, plain_catalog, max_path_candidates=1
    ) == _reference_bind_coverage_paths(ambig_one_doc, plain_catalog, max_path_candidates=1)


def test_single_artifact_workspace_and_relative_paths_for_same_file_union_to_one_line(tmp_path: Path) -> None:
    lcov = _artifact(
        tmp_path,
        "data/build/u/coverage/lcov.info",
        b"SF:/workspace/src/a.c\nDA:1,1\nend_of_record\nSF:src/a.c\nDA:1,0\nend_of_record\n",
    )
    result = ingest_coverage_artifacts(
        tmp_path,
        [{"build_unit_id": "u", "family": "native", "root": ".", "terminal_status": "SUCCEEDED", "artifacts": [lcov]}],
        {"src/a.c": "a" * 64},
    )
    unit = result["units"][0]
    assert unit["coverage_state"] == "complete"
    assert unit["gaps"] == []
    assert len(unit["files"]) == 1
    assert unit["totals"]["lines_total"] == 1 and unit["totals"]["lines_covered"] == 1
    assert unit["totals"]["lines_rate"] == 1.0

    bad_llvm = _artifact(
        tmp_path,
        "data/build/u/coverage/llvm.json",
        json.dumps({
            "type": "llvm.coverage.json.export",
            "data": [{
                "files": [
                    {"filename": "/workspace/src/a.c", "summary": {"lines": {"count": 1, "covered": 1}}},
                    {"filename": "src/a.c", "summary": {"lines": {"count": 1, "covered": 0}}},
                ]
            }],
        }).encode(),
    )
    bad_res = ingest_coverage_artifacts(
        tmp_path,
        [{"build_unit_id": "u", "family": "native", "root": ".", "terminal_status": "SUCCEEDED", "artifacts": [bad_llvm]}],
        {"src/a.c": "a" * 64},
    )["units"][0]
    assert bad_res["coverage_state"] == "unavailable"
    assert any("overlapping source summaries cannot be unioned" in gap for gap in bad_res["gaps"])
