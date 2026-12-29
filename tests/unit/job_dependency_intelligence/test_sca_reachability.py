"""Unit tests for indexed OSV matching, exact fallback, and symbol/FFI reachability (T-170)."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3

import jsonschema
import pytest

from appsec_review.jobs.job_dependency_intelligence.reachability import (
    DependencyIntelligenceSettings,
    REACHABILITY_IMPORTED,
    REACHABILITY_SCHEMA,
    REACHABILITY_SYMBOL,
    REACHABILITY_TRANSITIVE,
    REACHABILITY_UNKNOWN,
    evaluate_sca_reachability,
    scan_target_reachability_index,
    _compare_ecosystem_versions,
    _evaluate_advisory_version_bounds,
    _resolve_osv_source,
)
from appsec_review.jobs.job_third_party_data_sync.publication import publish_snapshot
from appsec_review.storage import file_sha256


ROOT = Path(__file__).resolve().parents[3]
SCHEMA_PATH = ROOT / "docs" / "schemas" / "dependency-intelligence" / "sca-reachability.schema.json"
SNAPSHOT = "a" * 64


def _build_osv_sqlite(db_path: Path, records: list[dict]) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        conn.execute("CREATE TABLE advisory (id TEXT PRIMARY KEY, modified TEXT, summary TEXT, withdrawn TEXT, raw_json TEXT NOT NULL)")
        conn.execute("CREATE TABLE package (advisory_id TEXT NOT NULL, ecosystem TEXT NOT NULL, name TEXT NOT NULL)")
        ecosystems = sorted({
            aff["package"]["ecosystem"]
            for rec in records
            for aff in rec.get("affected", [])
            if "package" in aff
        })
        conn.execute("INSERT INTO metadata VALUES ('ecosystems', ?)", (json.dumps(ecosystems),))
        for rec in records:
            conn.execute(
                "INSERT INTO advisory VALUES (?, ?, ?, ?, ?)",
                (rec["id"], "2026-01-01T00:00:00Z", rec.get("summary", ""), rec.get("withdrawn"), json.dumps(rec)),
            )
            for aff in rec.get("affected", []):
                pkg = aff.get("package", {})
                conn.execute(
                    "INSERT INTO package VALUES (?, ?, ?)",
                    (rec["id"], pkg.get("ecosystem", ""), pkg.get("name", "")),
                )


def _pin(root: Path, database: Path | None) -> dict:
    published = publish_snapshot(
        root, feed_id="osv", schema="appsec-review/osv-snapshot/1",
        files={"index/osv.sqlite": database} if database else {},
        manifest_fields={},
    )
    return {"feed_id": "osv", "snapshot_id": published["snapshot_id"],
            "manifest_sha256": published["manifest_sha256"],
            "directory": str(root / "snapshots" / published["snapshot_id"])}


def _files(target: Path, paths: list[str]) -> list[dict]:
    return [{"path": path, "sha256": file_sha256(target / path),
             "size_bytes": (target / path).stat().st_size} for path in paths]


def test_default_settings_use_index_mode_and_validate_bounds() -> None:
    cfg = DependencyIntelligenceSettings.from_settings({})
    assert cfg.osv_version_matching == "index"
    assert cfg.reachability_enabled is True
    with pytest.raises(ValueError, match="osv_version_matching"):
        DependencyIntelligenceSettings.from_settings({"osv_version_matching": "bogus"})


def test_indexed_osv_matching_keeps_unsupported_binding_as_context(tmp_path: Path) -> None:
    osv_root = tmp_path / "osv_snapshot"
    _build_osv_sqlite(
        osv_root / "index" / "osv.sqlite",
        [
            {
                "id": "GHSA-sym-0001",
                "aliases": ["CVE-2026-1001"],
                "database_specific": {"severity": "CRITICAL"},
                "affected": [
                    {
                        "package": {"ecosystem": "npm", "name": "semver-parse"},
                        "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.4.2"}]}],
                        "ecosystem_specific": {"imports": [{"path": "semver-parse", "symbols": ["parseUnsafeRange"]}]},
                    }
                ],
            },
            {
                "id": "GHSA-imp-0002",
                "aliases": ["CVE-2026-1002"],
                "database_specific": {"severity": "HIGH"},
                "affected": [
                    {
                        "package": {"ecosystem": "PyPI", "name": "jinja2"},
                        "versions": ["3.1.2"],
                        "ecosystem_specific": {"functions": ["xmlattr_filter"]},
                    }
                ],
            },
            {
                "id": "GHSA-trn-0003",
                "aliases": ["CVE-2026-1003"],
                "database_specific": {"severity": "MODERATE"},
                "affected": [
                    {
                        "package": {"ecosystem": "crates.io", "name": "smallvec"},
                        "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.6.1"}]}],
                    }
                ],
            },
            {
                "id": "GHSA-unr-0004",
                "aliases": ["CVE-2026-1004"],
                "database_specific": {"severity": "LOW"},
                "affected": [
                    {
                        "package": {"ecosystem": "Go", "name": "golang.org/x/net"},
                        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0.1.0"}, {"fixed": "0.23.0"}]}],
                    }
                ],
            },
        ],
    )

    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    (target / "src" / "app.ts").write_text(
        "import { parseUnsafeRange } from 'semver-parse';\nexport const r = parseUnsafeRange(input);\n",
        encoding="utf-8",
    )
    (target / "src" / "views.py").write_text(
        "import jinja2\nenv = jinja2.Environment(autoescape=True)\n",
        encoding="utf-8",
    )
    # Vendored file calling golang.org/x/net must NOT count as first-party usage
    (target / "vendor" / "net_wrap.go").mkdir(parents=True)
    (target / "vendor" / "net_wrap.go" / "wrap.go").write_text(
        'package wrap\nimport "golang.org/x/net/http2"\n',
        encoding="utf-8",
    )

    dependencies = [
        {"dependency_id": "dep-1", "name": "semver-parse", "version": "1.2.0", "purl": "pkg:npm/semver-parse@1.2.0", "direct": True},
        {"dependency_id": "dep-2", "name": "jinja2", "version": "3.1.2", "purl": "pkg:pypi/jinja2@3.1.2", "direct": True},
        {"dependency_id": "dep-3", "name": "smallvec", "version": "1.4.0", "purl": "pkg:cargo/smallvec@1.4.0", "direct": False},
        {"dependency_id": "dep-4", "name": "golang.org/x/net", "version": "0.19.0", "purl": "pkg:golang/golang.org/x/net@0.19.0", "direct": True},
    ]

    doc = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT,
        repository_root=ROOT,
        run_root=tmp_path / "run",
        target_root=target,
        dependencies=dependencies,
        osv_snapshot=_pin(osv_root, osv_root / "index/osv.sqlite"),
        partition_files=_files(target, ["src/app.ts", "src/views.py", "vendor/net_wrap.go/wrap.go"]),
    )

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.validate(instance=doc, schema=schema)

    assert doc["schema"] == REACHABILITY_SCHEMA
    assert doc["osv_matching_mode"] == "index"
    assert doc["osv_fallback_reason"] is None
    assert doc["telemetry"]["osv_matching_mode"] == "index"
    assert doc["telemetry"]["advisories_matched"] == 4
    assert doc["telemetry"]["symbol_reachable_count"] == 0

    by_id = {item["advisory_id"]: item for item in doc["advisories"]}
    assert by_id["GHSA-sym-0001"]["reachability"] == REACHABILITY_IMPORTED
    assert by_id["GHSA-sym-0001"]["call_sites"] == [{
        "path": "src/app.ts", "line": 1, "symbol": "semver-parse", "kind": "package_import",
        "ffi_mechanism": None, "file_sha256": file_sha256(target / "src/app.ts"),
    }]
    assert "reachability_symbol_binding_unsupported:src/app.ts" in doc["gaps"]
    assert by_id["GHSA-imp-0002"]["reachability"] == REACHABILITY_IMPORTED
    assert by_id["GHSA-trn-0003"]["reachability"] == REACHABILITY_TRANSITIVE
    assert by_id["GHSA-unr-0004"]["reachability"] == REACHABILITY_UNKNOWN
    assert doc["coverage"] == "partial"
    assert doc["osv_snapshot"]["index_sha256"] == file_sha256(osv_root / "index/osv.sqlite")


def test_missing_index_does_not_fallback_to_unverified_raw_directory(tmp_path: Path, monkeypatch) -> None:
    raw_dir = tmp_path / "osv_unindexed"
    raw_dir.mkdir(parents=True)
    (raw_dir / "PYSEC-2026-99.json").write_text(
        json.dumps({
            "id": "PYSEC-2026-99",
            "aliases": ["CVE-2026-9999"],
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "pyyaml"},
                    "versions": ["5.3.1"],
                    "ecosystem_specific": {"functions": ["full_load"]},
                }
            ],
        }),
        encoding="utf-8",
    )
    target = tmp_path / "target"
    target.mkdir()
    (target / "loader.py").write_text("from pyyaml import full_load\nfull_load(raw)\n", encoding="utf-8")

    monkeypatch.setattr(Path, "rglob", lambda *_: pytest.fail("no unverified file walk"))
    doc = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT,
        repository_root=ROOT,
        run_root=tmp_path / "run",
        target_root=target,
        dependencies=[{"dependency_id": "d-yaml", "name": "pyyaml", "version": "5.3.1", "ecosystem": "pypi"}],
        osv_snapshot=_pin(raw_dir, None),
        partition_files=_files(target, ["loader.py"]),
    )

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.validate(instance=doc, schema=schema)
    assert doc["configured_osv_mode"] == "index"
    assert doc["osv_matching_mode"] == "index"
    assert doc["osv_fallback_reason"] == "osv_snapshot_index_unavailable"
    assert "osv_snapshot_index_unavailable" in doc["gaps"]
    assert doc["telemetry"]["advisories_matched"] == 0


def test_eight_ecosystem_native_ffi_context_does_not_prove_vulnerable_symbol_use(tmp_path: Path) -> None:
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    (target / "src" / "bridge.py").write_text(
        'import ctypes\nz = ctypes.CDLL("libz.so.1")\nz.inflate(buf)\n', encoding="utf-8"
    )
    (target / "src" / "NativePin.cs").write_text(
        'using System.Runtime.InteropServices;\nclass P { [DllImport("libexpat", EntryPoint="XML_Parse")] static extern int XML_Parse(nint p); }\n',
        encoding="utf-8",
    )
    (target / "src" / "JniBridge.java").write_text(
        'class JniBridge { static { System.loadLibrary("lz4"); } public native int LZ4_decompress_fast(byte[] s); }\n',
        encoding="utf-8",
    )
    (target / "src" / "ffi_wrap.rb").write_text(
        'require "ffi"\nmodule Bz; extend FFI::Library; ffi_lib "bz2"; attach_function :BZ2_bzDecompress, [:pointer], :int; end\n',
        encoding="utf-8",
    )
    (target / "src" / "ffi.rs").write_text(
        '#[link(name = "zstd")]\nextern "C" { fn ZSTD_decompress(dst: *mut u8) -> usize; }\n',
        encoding="utf-8",
    )
    (target / "src" / "cgo.go").write_text(
        'package main\n// #cgo LDFLAGS: -lwebp\nimport "C"\nfunc dec() { C.WebPDecodeRGBA(nil, 0, nil, nil) }\n',
        encoding="utf-8",
    )
    (target / "src" / "ffi.php").write_text(
        '<?php\n$ffi = FFI::cdef("int cJSON_Parse(const char *v);", "libcjson.so");\n$ffi->cJSON_Parse($s);\n',
        encoding="utf-8",
    )
    (target / "src" / "dl.cpp").write_text(
        'extern "C" int archive_read_data(void* a);\nvoid run(void* h) { dlopen("libarchive.so", 1); archive_read_data(h); }\n',
        encoding="utf-8",
    )

    native_matches = [
        {"cve_id": "CVE-2022-37434", "name": "z", "version": "1.2.12", "purl": "pkg:generic/z@1.2.12", "severity": "CRITICAL", "dependency_ids": ["d1"]},
        {"cve_id": "CVE-2022-25235", "name": "expat", "version": "2.4.4", "purl": "pkg:generic/expat@2.4.4", "severity": "CRITICAL", "dependency_ids": ["d2"]},
        {"cve_id": "CVE-2019-17543", "name": "lz4", "version": "1.9.1", "purl": "pkg:generic/lz4@1.9.1", "severity": "HIGH", "dependency_ids": ["d3"]},
        {"cve_id": "CVE-2019-12900", "name": "bz2", "version": "1.0.6", "purl": "pkg:generic/bz2@1.0.6", "severity": "CRITICAL", "dependency_ids": ["d4"]},
        {"cve_id": "CVE-2022-4899", "name": "zstd", "version": "1.5.2", "purl": "pkg:generic/zstd@1.5.2", "severity": "HIGH", "dependency_ids": ["d5"]},
        {"cve_id": "CVE-2023-4863", "name": "webp", "version": "1.3.1", "purl": "pkg:generic/webp@1.3.1", "severity": "CRITICAL", "dependency_ids": ["d6"]},
        {"cve_id": "CVE-2024-31755", "name": "cjson", "version": "1.7.17", "purl": "pkg:generic/cjson@1.7.17", "severity": "HIGH", "dependency_ids": ["d7"]},
        {"cve_id": "CVE-2024-20696", "name": "archive", "version": "3.7.1", "purl": "pkg:generic/archive@3.7.1", "severity": "HIGH", "dependency_ids": ["d8"]},
    ]

    doc = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT,
        repository_root=ROOT,
        run_root=tmp_path / "run",
        target_root=target,
        dependencies=[{"dependency_id": row["dependency_ids"][0], "name": row["name"],
                       "version": row["version"], "purl": row["purl"]} for row in native_matches],
        native_advisory_matches=native_matches,
        partition_files=_files(target, [
            "src/bridge.py", "src/NativePin.cs", "src/JniBridge.java", "src/ffi_wrap.rb",
            "src/ffi.rs", "src/cgo.go", "src/ffi.php", "src/dl.cpp",
        ]),
    )

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.validate(instance=doc, schema=schema)
    assert doc["telemetry"]["advisories_matched"] == 8
    assert doc["telemetry"]["ffi_boundary_matches"] == 8
    assert doc["telemetry"]["symbol_reachable_count"] == 0
    for adv in doc["advisories"]:
        assert adv["reachability"] == REACHABILITY_IMPORTED
        assert adv["ffi_mechanisms"]
        assert adv["call_sites"]
        assert all(site["kind"] == "ffi_boundary" for site in adv["call_sites"])
        assert f"reachability_native_symbol_binding_not_established:{adv['advisory_id']}" in doc["gaps"]


def test_empty_partition_never_walks_target_and_has_unknown_reachability(tmp_path, monkeypatch):
    target = tmp_path / "target"
    target.mkdir()
    (target / "hidden.py").write_text("import pyyaml\n", encoding="utf-8")
    monkeypatch.setattr(Path, "rglob", lambda *_: pytest.fail("empty inventory is not permission to scan"))
    doc = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT, repository_root=ROOT, run_root=tmp_path / "run",
        target_root=target, dependencies=[],
        scanner_advisories=[{"advisory": "CVE-2026-1111", "package": "pyyaml"}],
    )
    assert doc["advisories"][0]["reachability"] == REACHABILITY_UNKNOWN
    assert any("reachability_partition_empty" in gap for gap in doc["gaps"])
    assert "osv_snapshot_not_admitted" in doc["gaps"]


@pytest.mark.parametrize("defect", ["unhashed", "tampered", "symlink"])
def test_reachability_source_requires_accepted_hash_and_path_custody(tmp_path, defect):
    source = tmp_path / "app.py"
    source.write_text("import pyyaml\n", encoding="utf-8")
    files = _files(tmp_path, ["app.py"])
    if defect == "unhashed":
        files[0].pop("sha256")
    elif defect == "tampered":
        source.write_text("import pillow\n", encoding="utf-8")
    else:
        source.rename(tmp_path / "other.py")
        source.symlink_to(tmp_path / "other.py")
    with pytest.raises(ValueError):
        scan_target_reachability_index(target_root=tmp_path, partition_files=files)


def test_source_and_callsite_caps_are_named_gaps(tmp_path):
    (tmp_path / "a.py").write_text("import pyyaml\npyyaml.load(x)\npyyaml.load(y)\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("import pyyaml\n", encoding="utf-8")
    files = _files(tmp_path, ["a.py", "b.py"])
    index = scan_target_reachability_index(target_root=tmp_path, partition_files=files, max_source_files=1)
    assert any("source_files_truncated" in gap for gap in index["gaps"])
    index = scan_target_reachability_index(target_root=tmp_path, partition_files=files, max_bytes_per_file=1)
    assert len(index["gaps"]) == 2 and not index["imports"]
    doc = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT, repository_root=ROOT, run_root=tmp_path / "run",
        target_root=tmp_path, partition_files=files,
        dependencies=[{"dependency_id": "yaml", "name": "pyyaml", "version": "1.0",
                       "purl": "pkg:pypi/pyyaml@1.0"}],
        scanner_advisories=[{"advisory": "CVE-2026-1111", "package": "pyyaml",
                            "version": "1.0", "purl": "pkg:pypi/pyyaml@1.0",
                            "affected_symbols": ["load"], "affected_modules": ["pyyaml"]}],
        settings=DependencyIntelligenceSettings(max_call_sites_per_advisory=1),
    )
    assert any("call_sites_truncated" in gap for gap in doc["gaps"])
    assert len(doc["advisories"][0]["call_sites"]) == 1


def test_osv_pin_rejects_unverified_sources_tampering_and_foreign_claim(tmp_path):
    database = tmp_path / "build.sqlite"
    _build_osv_sqlite(database, [])
    pin = _pin(tmp_path / "feed", database)
    for unverified in (database, lambda *_: pin, {"directory": pin["directory"]}):
        with pytest.raises(ValueError, match="immutable snapshot pin"):
            _resolve_osv_source(ROOT, tmp_path, unverified)
    conflicting = {"inputs": [
        {
            "producer": "job_third_party_data_sync", "output_kind": "feed_snapshot",
            "selector": "osv", "status": "available",
            "identity": {"feed_id": "osv", "snapshot_id": pin["snapshot_id"], "manifest_sha256": pin["manifest_sha256"]},
        },
        {
            "producer": "job_third_party_data_sync", "output_kind": "feed_snapshot",
            "selector": "osv", "status": "available",
            "identity": {"feed_id": "osv", "snapshot_id": "sha256-" + "0" * 24, "manifest_sha256": "0" * 64},
        },
    ]}
    with pytest.raises(ValueError, match="conflicting admitted OSV snapshots"):
        _resolve_osv_source(ROOT, tmp_path, None, conflicting)
    path = Path(pin["directory"]) / "index/osv.sqlite"
    path.write_bytes(b"tampered")
    with pytest.raises(ValueError, match="index hash mismatch"):
        _resolve_osv_source(ROOT, tmp_path, pin)
    manifest = Path(pin["directory"]) / "manifest.json"
    manifest.write_bytes(b"{}")
    with pytest.raises(ValueError, match="manifest hash mismatch"):
        _resolve_osv_source(ROOT, tmp_path, pin)


def test_osv_caps_and_exact_matching_use_verified_index_without_foreign_package_hit(tmp_path):
    database = tmp_path / "build.sqlite"
    records = [
        {"id": f"ADV-{i}", "affected": [{"package": {"ecosystem": "npm", "name": "pkg"},
                                       "versions": ["1.0"]}]} for i in range(3)
    ]
    records.insert(0, {"id": "ADV--foreign", "affected": [
        {"package": {"ecosystem": "npm", "name": "pkg"}, "ranges": [{"type": "GIT", "events": []}]},
        {"package": {"ecosystem": "npm", "name": "other"}, "versions": ["1.0"]},
    ]})
    _build_osv_sqlite(database, records)
    pin = _pin(tmp_path / "feed", database)
    arguments = dict(
        source_fingerprint=SNAPSHOT, repository_root=ROOT, run_root=tmp_path / "run",
        target_root=None, dependencies=[{"name": "pkg", "version": "1.0", "ecosystem": "npm"}],
        osv_snapshot=pin,
    )
    capped = evaluate_sca_reachability(**arguments, settings=DependencyIntelligenceSettings(
        max_osv_candidates_per_package=2))
    assert any("truncated:advisories_per_package" in gap for gap in capped["gaps"])
    assert [r["advisory_id"] for r in capped["advisories"]] == ["ADV-0"]
    exact = evaluate_sca_reachability(**arguments, settings=DependencyIntelligenceSettings(
        osv_version_matching="exact", max_advisories=1))
    assert [r["advisory_id"] for r in exact["advisories"]] == ["ADV-0"]
    assert exact["advisories"][0]["match_sources"] == ["osv-exact"]
    assert "osv_advisories_truncated" in exact["gaps"]


def test_claim_selected_osv_snapshot_ignores_new_current_and_records_read(tmp_path):
    from appsec_review.storage import atomic_json

    database = tmp_path / "build.sqlite"
    _build_osv_sqlite(database, [])
    pin = _pin(tmp_path / "data/feeds/osv", database)
    run_root = tmp_path / "run"
    resolved = run_root / "data/configuration/resolved.json"
    atomic_json(resolved, {"jobs": {"job_third_party_data_sync": {"steps": {
        "osv_sync": {"settings": {"feed_root": "data/feeds/osv"}},
    }}}})
    atomic_json(resolved.parent / "manifest.json", {"resolved_sha256": file_sha256(resolved)})
    atomic_json(tmp_path / "data/feeds/osv/current.json", {"snapshot_id": "newer-unadmitted"})
    identity = {key: pin[key] for key in ("feed_id", "snapshot_id", "manifest_sha256")}
    selection = {"inputs": [{
        "producer": "job_third_party_data_sync", "output_kind": "feed_snapshot", "selector": "osv",
        "schema": "appsec-review/public-feed-use/1", "status": "available", "identity": identity, "reason": None,
    }]}
    path, observed, gap = _resolve_osv_source(tmp_path, run_root, None, selection)
    assert path == Path(pin["directory"]) / "index/osv.sqlite"
    assert observed["manifest_sha256"] == pin["manifest_sha256"] and gap is None
    assert observed["snapshot_id"] == pin["snapshot_id"]


def test_malformed_pinned_osv_database_preserves_database_error(tmp_path):
    database = tmp_path / "invalid.sqlite"
    database.write_bytes(b"not a database")
    pin = _pin(tmp_path / "feed", database)
    with pytest.raises(sqlite3.DatabaseError, match="not a database"):
        evaluate_sca_reachability(
            source_fingerprint=SNAPSHOT, repository_root=ROOT, run_root=tmp_path / "run",
            target_root=None, dependencies=[], osv_snapshot=pin,
        )


def _python_advisory(
    tmp_path: Path, source: str, *, cap: int = 32, additional_sources: dict[str, str] | None = None,
) -> dict:
    (tmp_path / "app.py").write_text(source, encoding="utf-8")
    for path, text in (additional_sources or {}).items():
        (tmp_path / path).write_text(text, encoding="utf-8")
    database = tmp_path / "build.sqlite"
    _build_osv_sqlite(database, [{
        "id": "PYSEC-binding",
        "affected": [{
            "package": {"ecosystem": "PyPI", "name": "danger"},
            "versions": ["1.0"],
            "ecosystem_specific": {"imports": [{"path": "danger", "symbols": ["parse"]}]},
        }],
    }])
    return evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT, repository_root=ROOT, run_root=tmp_path / "run",
        target_root=tmp_path, partition_files=_files(tmp_path, ["app.py", *sorted(additional_sources or {})]),
        dependencies=[{"dependency_id": "danger-old", "name": "danger", "version": "1.0",
                       "purl": "pkg:pypi/danger@1.0"}],
        osv_snapshot=_pin(tmp_path / "feed", database),
        settings=DependencyIntelligenceSettings(max_call_sites_per_advisory=cap),
    )


@pytest.mark.parametrize("source", [
    "from danger import parse\n",
    "import danger\ndef parse(x): return x\nparse(value)\n",
    "from danger import parse\ndef wrapper(parse): return parse(value)\n",
    "import danger\ndef wrapper(danger): return danger.parse(value)\n",
    "from danger import parse\nparse = local\nparse(value)\n",
    "from danger import parse\nother.parse(value)\n",
    "import danger\n# danger.parse(value)\ntext = 'danger.parse(value)'\n",
], ids=["import-only", "local-function", "shadowed-function", "shadowed-module",
        "reassignment", "foreign-receiver", "comment-string"])
def test_imports_and_unrelated_calls_do_not_establish_symbol_use(tmp_path, source):
    doc = _python_advisory(tmp_path, source)
    record = doc["advisories"][0]
    assert record["reachability"] == REACHABILITY_IMPORTED
    assert not any(site["kind"] == "symbol_call" for site in record["call_sites"])
    assert doc["telemetry"]["symbol_reachable_count"] == 0


@pytest.mark.parametrize("source", [
    "from danger import parse as decode\ndecode(value)\n",
    "import danger as parser\nparser.parse(value)\n",
], ids=["symbol-alias", "module-alias"])
def test_unambiguous_import_bound_calls_have_real_source_locations(tmp_path, source):
    doc = _python_advisory(tmp_path, source)
    record = doc["advisories"][0]
    assert record["reachability"] == REACHABILITY_SYMBOL
    assert record["call_sites"] == [{
        "path": "app.py", "line": 2, "symbol": "parse", "kind": "symbol_call",
        "ffi_mechanism": None, "file_sha256": file_sha256(tmp_path / "app.py"),
    }]
    jsonschema.validate(doc, json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))


@pytest.mark.parametrize("cap", [3, 32, 35, 64])
def test_callsite_limit_counts_unique_locations_without_hidden_cap(tmp_path, cap):
    doc = _python_advisory(tmp_path, "import danger\n" + "danger.parse(value)\n" * 40, cap=cap)
    sites = doc["advisories"][0]["call_sites"]
    assert [site["line"] for site in sites] == list(range(2, 2 + min(cap, 40)))
    truncation = [gap for gap in doc["gaps"] if "reachability_call_sites_truncated:" in gap]
    assert truncation == (
        [f"reachability_call_sites_truncated:PYSEC-binding:pkg:pypi/danger@1.0:omitted={40 - cap}"]
        if cap < 40 else []
    )


def test_native_library_load_does_not_bind_unrelated_print_call(tmp_path):
    (tmp_path / "app.py").write_text(
        'import ctypes\nz = ctypes.CDLL("libz.so.1")\nprint("hello")\n', encoding="utf-8")
    doc = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT, repository_root=ROOT, run_root=tmp_path / "run",
        target_root=tmp_path, partition_files=_files(tmp_path, ["app.py"]),
        dependencies=[{"dependency_id": "z-old", "name": "z", "version": "1.0",
                       "purl": "pkg:generic/z@1.0"}],
        native_advisory_matches=[{"cve_id": "CVE-2026-1234", "name": "z", "version": "1.0",
                                 "purl": "pkg:generic/z@1.0", "dependency_ids": ["z-old"]}],
        settings=DependencyIntelligenceSettings(osv_version_matching="disabled"),
    )
    assert doc["advisories"][0]["reachability"] == REACHABILITY_IMPORTED
    assert all(site["symbol"] != "print" for site in doc["advisories"][0]["call_sites"])


def test_local_module_prevents_external_package_symbol_binding(tmp_path):
    doc = _python_advisory(
        tmp_path, "import danger\ndanger.parse(value)\n",
        additional_sources={"danger.py": "def parse(value): return value\n"},
    )
    assert doc["advisories"][0]["reachability"] == REACHABILITY_UNKNOWN
    assert "reachability_python_binding_ambiguous:app.py" in doc["gaps"]


def test_invalid_python_remains_unknown_with_parse_gap(tmp_path):
    doc = _python_advisory(tmp_path, "from danger import parse\nif (: parse(value)\n")
    assert doc["advisories"][0]["reachability"] == REACHABILITY_UNKNOWN
    assert "reachability_python_parse_failed:app.py" in doc["gaps"]


@pytest.mark.parametrize("purl,version,expected", [
    ("pkg:npm/same@1.0", "1.0", ["old"]),
    ("pkg:npm/same@1.0", None, ["old"]),
    ("pkg:npm/same@1.0", "2.0", []),
    (None, "1.0", []),
    ("pkg:npm/other/same@1.0", "1.0", []),
], ids=["exact", "purl-version", "conflict", "unknown", "foreign-namespace"])
def test_scanner_binding_uses_coordinates_not_display_name(tmp_path, purl, version, expected):
    from appsec_review.indexing.links import advisory_pairs

    observations = advisory_pairs({"payload": {"scanner_identity": "grype/fixture", "observation": {
        "matches": [{"vulnerability": {"id": "CVE-2026-1234"},
                     "artifact": {"name": "same", "version": version, "purl": purl}}],
    }}})
    doc = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT, repository_root=ROOT, run_root=tmp_path / "run",
        target_root=None, dependencies=[
            {"dependency_id": identifier, "name": "same", "version": release,
             "purl": f"pkg:{eco}/same@{release}"}
            for identifier, eco, release in [
                ("old", "npm", "1.0"), ("fixed", "npm", "2.0"), ("foreign", "pypi", "1.0"),
            ]
        ], scanner_advisories=observations,
        settings=DependencyIntelligenceSettings(osv_version_matching="disabled"),
    )
    record = doc["advisories"][0]
    assert record["dependency_ids"] == expected
    if not expected:
        assert record["reachability"] == REACHABILITY_UNKNOWN
        assert any("sca_dependency_binding_unresolved:" in gap for gap in doc["gaps"])


def test_same_advisory_separates_ecosystems_and_osv_fixed_versions(tmp_path):
    database = tmp_path / "build.sqlite"
    _build_osv_sqlite(database, [{
        "id": "CVE-2026-1234", "affected": [{
            "package": {"ecosystem": "npm", "name": "same"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}],
        }],
    }])
    dependencies = [
        {"dependency_id": identifier, "name": "same", "version": release,
         "purl": f"pkg:{eco}/same@{release}"}
        for identifier, eco, release in [
            ("old", "npm", "1.0.0"), ("fixed", "npm", "2.0.0"), ("foreign", "pypi", "1.0.0"),
        ]
    ]
    doc = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT, repository_root=ROOT, run_root=tmp_path / "run",
        target_root=None, dependencies=dependencies, osv_snapshot=_pin(tmp_path / "feed", database),
        scanner_advisories=[{"advisory": "CVE-2026-1234", "package": "same", "version": "1.0.0",
                             "purl": "pkg:pypi/same@1.0.0"}],
    )
    assert [(row["ecosystem"], row["dependency_ids"]) for row in doc["advisories"]] == [
        ("PyPI", ["foreign"]), ("npm", ["old"]),
    ]


def test_scanner_binding_preserves_purl_qualifiers_and_explicit_instance_ids(tmp_path):
    base = "pkg:generic/same@1.0"
    dependencies = [
        {"dependency_id": identifier, "name": "same", "version": "1.0", "purl": base + qualifier}
        for identifier, qualifier in [("plain", ""), ("x86", "?arch=x86"), ("arm", "?arch=arm")]
    ]
    doc = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT, repository_root=ROOT, run_root=tmp_path / "run",
        target_root=None, dependencies=dependencies,
        scanner_advisories=[{"advisory": "CVE-2026-1234", "package": "same",
                             "purl": base + "?arch=arm", "version": "1.0"}],
        native_advisory_matches=[{"cve_id": "CVE-2026-1235", "name": "same",
                                 "purl": base, "version": "1.0", "dependency_ids": ["arm"]}],
        settings=DependencyIntelligenceSettings(osv_version_matching="disabled"),
    )
    by_id = {row["advisory_id"]: row for row in doc["advisories"]}
    assert by_id["CVE-2026-1234"]["dependency_ids"] == ["arm"]
    assert by_id["CVE-2026-1235"]["dependency_ids"] == []


def test_osv_symbols_are_taken_only_from_the_version_matched_affected_entry(tmp_path):
    database = tmp_path / "build.sqlite"
    _build_osv_sqlite(database, [{
        "id": "PYSEC-binding", "affected": [
            {"package": {"ecosystem": "PyPI", "name": "danger"}, "versions": [version],
             "ecosystem_specific": {"imports": [{"path": "danger", "symbols": [symbol]}]}}
            for version, symbol in [("1.0", "other"), ("2.0", "parse")]
        ],
    }])
    (tmp_path / "app.py").write_text("import danger\ndanger.parse(value)\n", encoding="utf-8")
    doc = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT, repository_root=ROOT, run_root=tmp_path / "run",
        target_root=tmp_path, partition_files=_files(tmp_path, ["app.py"]),
        dependencies=[{"dependency_id": "old", "name": "danger", "purl": "pkg:pypi/danger@1.0"}],
        osv_snapshot=_pin(tmp_path / "feed", database),
    )
    assert doc["advisories"][0]["affected_symbols"] == ["danger.other"]
    assert doc["advisories"][0]["reachability"] == REACHABILITY_IMPORTED


def test_multiple_installed_versions_do_not_select_a_source_import_instance(tmp_path):
    (tmp_path / "app.py").write_text("import danger\ndanger.parse(value)\n", encoding="utf-8")
    doc = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT, repository_root=ROOT, run_root=tmp_path / "run",
        target_root=tmp_path, partition_files=_files(tmp_path, ["app.py"]),
        dependencies=[{"dependency_id": version, "name": "danger", "purl": f"pkg:pypi/danger@{version}"}
                      for version in ["1.0", "2.0"]],
        scanner_advisories=[{"advisory": "PYSEC-binding", "package": "danger", "version": "1.0",
                             "purl": "pkg:pypi/danger@1.0", "affected_symbols": ["parse"],
                             "affected_modules": ["danger"]}],
        settings=DependencyIntelligenceSettings(osv_version_matching="disabled"),
    )
    assert doc["advisories"][0]["dependency_ids"] == ["1.0"]
    assert doc["advisories"][0]["reachability"] == REACHABILITY_IMPORTED
    assert "reachability_package_binding_ambiguous:PYSEC-binding:danger" in doc["gaps"]


@pytest.mark.parametrize("purl,modules,expected", [
    ("pkg:npm/danger@1.0", ["danger"], REACHABILITY_UNKNOWN),
    ("pkg:pypi/danger@1.0", [], REACHABILITY_IMPORTED),
], ids=["foreign-source-ecosystem", "missing-module-map"])
def test_source_name_alone_does_not_bind_package_symbols(tmp_path, purl, modules, expected):
    (tmp_path / "app.py").write_text("import danger\ndanger.parse(value)\n", encoding="utf-8")
    doc = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT, repository_root=ROOT, run_root=tmp_path / "run",
        target_root=tmp_path, partition_files=_files(tmp_path, ["app.py"]),
        dependencies=[{"dependency_id": "dep", "name": "danger", "purl": purl}],
        scanner_advisories=[{"advisory": "ADV-binding", "package": "danger", "purl": purl,
                             "affected_symbols": ["parse"], "affected_modules": modules}],
        settings=DependencyIntelligenceSettings(osv_version_matching="disabled"),
    )
    assert doc["advisories"][0]["dependency_ids"] == ["dep"]
    assert doc["advisories"][0]["reachability"] == expected
    assert "reachability_symbol_binding_not_established:ADV-binding" in doc["gaps"]


def test_merged_observations_do_not_invent_module_symbol_pairs(tmp_path):
    (tmp_path / "app.py").write_text("import danger\ndanger.parse(value)\n", encoding="utf-8")
    observation = {"advisory": "ADV-binding", "package": "danger", "purl": "pkg:pypi/danger@1.0"}
    doc = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT, repository_root=ROOT, run_root=tmp_path / "run",
        target_root=tmp_path, partition_files=_files(tmp_path, ["app.py"]),
        dependencies=[{"dependency_id": "dep", "name": "danger", "purl": observation["purl"]}],
        scanner_advisories=[
            {**observation, "affected_symbols": ["parse"]},
            {**observation, "affected_symbols": ["other"], "affected_modules": ["danger"]},
        ],
        settings=DependencyIntelligenceSettings(osv_version_matching="disabled"),
    )
    assert len(doc["advisories"]) == 1
    assert doc["advisories"][0]["reachability"] == REACHABILITY_IMPORTED


@pytest.mark.parametrize("defect", ["missing-instance-id", "incomplete-competing-release"])
def test_incomplete_dependency_evidence_never_fabricates_symbol_binding(tmp_path, defect):
    (tmp_path / "app.py").write_text("import danger\ndanger.parse(value)\n", encoding="utf-8")
    dependencies = [{"name": "danger", "purl": "pkg:pypi/danger@1.0"}]
    if defect == "incomplete-competing-release":
        dependencies[0]["dependency_id"] = "old"
        dependencies.append({"dependency_id": "other", "name": "danger"})
    doc = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT, repository_root=ROOT, run_root=tmp_path / "run",
        target_root=tmp_path, partition_files=_files(tmp_path, ["app.py"]), dependencies=dependencies,
        scanner_advisories=[{"advisory": "ADV-binding", "package": "danger", "purl": "pkg:pypi/danger@1.0",
                             "affected_symbols": ["parse"], "affected_modules": ["danger"]}],
        settings=DependencyIntelligenceSettings(osv_version_matching="disabled"),
    )
    assert doc["advisories"][0]["dependency_ids"] == (
        [] if defect == "missing-instance-id" else ["old"])
    assert doc["advisories"][0]["reachability"] == (
        REACHABILITY_UNKNOWN if defect == "missing-instance-id" else REACHABILITY_IMPORTED)


def test_osv_indexed_matching_skips_native_dependencies_and_uses_verified_manifest_ecosystems(
    tmp_path: Path,
) -> None:
    db_src = tmp_path / "raw" / "osv.sqlite"
    _build_osv_sqlite(
        db_src,
        [
            {
                "id": "GHSA-pypi-demo",
                "aliases": ["CVE-2026-4242"],
                "affected": [
                    {
                        "package": {"ecosystem": "PyPI", "name": "demo"},
                        "versions": ["1.1.0"],
                    }
                ],
            }
        ],
    )
    with sqlite3.connect(db_src) as rw_conn:
        rw_conn.execute("DELETE FROM metadata WHERE key = 'ecosystems'")
        rw_conn.commit()

    feed_root = tmp_path / "feeds" / "osv"
    published = publish_snapshot(
        feed_root,
        feed_id="osv",
        schema="appsec-review/osv-snapshot/1",
        files={"index/osv.sqlite": db_src},
        manifest_fields={"ecosystems": ["PyPI"]},
    )
    snap_dir = feed_root / "snapshots" / published["snapshot_id"]
    pinned = {
        "feed_id": "osv",
        "snapshot_id": published["snapshot_id"],
        "manifest_sha256": published["manifest_sha256"],
        "directory": str(snap_dir),
    }

    target = tmp_path / "target"
    target.mkdir()
    (target / "app.py").write_text("import demo\nimport requests\n", encoding="utf-8")
    deps = [
        {
            "dependency_id": "dep-zlib",
            "name": "zlib",
            "version": "1.2.11",
            "purl": "pkg:generic/zlib@1.2.11",
            "native_candidates": [{"candidate_id": "nat-zlib"}],
        },
        {
            "dependency_id": "dep-xxhash",
            "name": "xxhash",
            "version": None,
            "purl": None,
            "native_candidates": [{"candidate_id": "nat-xxhash"}],
        },
        {
            "dependency_id": "dep-demo",
            "name": "demo",
            "package_manager": "pypi",
            "version": "1.1.0",
            "purl": "pkg:pypi/demo@1.1.0",
        },
        {
            "dependency_id": "dep-clean",
            "name": "requests",
            "package_manager": "pypi",
            "version": "2.32.0",
            "purl": "pkg:pypi/requests@2.32.0",
        },
    ]
    doc = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT,
        repository_root=ROOT,
        run_root=tmp_path / "run",
        target_root=target,
        partition_files=_files(target, ["app.py"]),
        dependencies=deps,
        scanner_advisories=[],
        osv_snapshot=pinned,
        settings=DependencyIntelligenceSettings(osv_version_matching="index"),
    )
    assert [adv["advisory_id"] for adv in doc["advisories"]] == ["GHSA-pypi-demo"]
    assert not any("snapshot_ecosystems_unrecorded" in g for g in doc["gaps"])
    assert not any("osv_dependency_identity_incomplete" in g for g in doc["gaps"])

    # When neither SQLite metadata nor snapshot manifest records ecosystems, fail closed with gap.
    feed_unrecorded = tmp_path / "feeds" / "osv-unrecorded"
    pub_unrecorded = publish_snapshot(
        feed_unrecorded,
        feed_id="osv",
        schema="appsec-review/osv-snapshot/1",
        files={"index/osv.sqlite": db_src},
        manifest_fields={},
    )
    pinned_unrecorded = {
        "feed_id": "osv",
        "snapshot_id": pub_unrecorded["snapshot_id"],
        "manifest_sha256": pub_unrecorded["manifest_sha256"],
        "directory": str(feed_unrecorded / "snapshots" / pub_unrecorded["snapshot_id"]),
    }
    doc_unrecorded = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT,
        repository_root=ROOT,
        run_root=tmp_path / "run-unrecorded",
        target_root=target,
        partition_files=_files(target, ["app.py"]),
        dependencies=[deps[3]],
        scanner_advisories=[],
        osv_snapshot=pinned_unrecorded,
        settings=DependencyIntelligenceSettings(osv_version_matching="index"),
    )
    assert "osv:dep-clean:snapshot_ecosystems_unrecorded" in doc_unrecorded["gaps"]

    # Tampering with manifest.json fails closed via SHA-256 verification.
    snap_manifest = snap_dir / "manifest.json"
    tampered = json.loads(snap_manifest.read_text(encoding="utf-8"))
    tampered["ecosystems"] = ["PyPI", "crates.io"]
    snap_manifest.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(ValueError, match="manifest hash mismatch"):
        evaluate_sca_reachability(
            source_fingerprint=SNAPSHOT,
            repository_root=ROOT,
            run_root=tmp_path / "run-tampered",
            target_root=target,
            partition_files=_files(target, ["app.py"]),
            dependencies=[deps[3]],
            scanner_advisories=[],
            osv_snapshot=pinned,
            settings=DependencyIntelligenceSettings(osv_version_matching="index"),
        )


def test_github_actions_purl_resolves_to_osv_github_actions_ecosystem(tmp_path: Path) -> None:
    from appsec_review.jobs.job_dependency_intelligence.reachability import _package_coordinate

    assert _package_coordinate(
        {
            "name": "actions/checkout",
            "version": "v7.0.1",
            "purl": "pkg:github/actions/checkout@v7.0.1",
        }
    ) == ("GitHub Actions", "actions/checkout", "v7.0.1", "")
    assert _package_coordinate(
        {
            "name": "github/codeql-action/analyze",
            "version": "v4",
            "purl": "pkg:github/github/codeql-action@v4#analyze",
        }
    ) == ("GitHub Actions", "github/codeql-action", "v4", '[[], "analyze"]')
    assert _package_coordinate(
        {
            "name": "checkout",
            "version": "v1",
            "purl": "pkg:github/checkout@v1",
        }
    ) is None

    target = tmp_path / "target"
    target.mkdir()
    (target / "app.py").write_text("print('ok')\n", encoding="utf-8")
    db_src = tmp_path / "raw-gha" / "osv.sqlite"
    _build_osv_sqlite(
        db_src,
        [
            {
                "id": "GHSA-gha-checkout",
                "modified": "2026-01-01T00:00:00Z",
                "summary": "Checkout workflow advisory",
                "affected": [
                    {
                        "package": {"ecosystem": "GitHub Actions", "name": "actions/checkout"},
                        "versions": ["v3.0.0"],
                    }
                ],
            }
        ],
    )
    feed_root = tmp_path / "feeds" / "osv-gha"
    published = publish_snapshot(
        feed_root,
        feed_id="osv",
        schema="appsec-review/osv-snapshot/1",
        files={"index/osv.sqlite": db_src},
        manifest_fields={"ecosystems": ["GitHub Actions"]},
    )
    pinned = {
        "feed_id": "osv",
        "snapshot_id": published["snapshot_id"],
        "manifest_sha256": published["manifest_sha256"],
        "directory": str(feed_root / "snapshots" / published["snapshot_id"]),
    }
    doc = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT,
        repository_root=ROOT,
        run_root=tmp_path / "run-gha",
        target_root=target,
        partition_files=_files(target, ["app.py"]),
        dependencies=[
            {
                "dependency_id": "dep-checkout-vuln",
                "name": "actions/checkout",
                "version": "v3.0.0",
                "purl": "pkg:github/actions/checkout@v3.0.0",
            },
            {
                "dependency_id": "dep-codeql-subpath",
                "name": "github/codeql-action/analyze",
                "version": "v4",
                "purl": "pkg:github/github/codeql-action@v4#analyze",
            },
        ],
        scanner_advisories=[],
        osv_snapshot=pinned,
        settings=DependencyIntelligenceSettings(osv_version_matching="index"),
    )
    assert [adv["advisory_id"] for adv in doc["advisories"]] == ["GHSA-gha-checkout"]
    assert not any("osv_dependency_identity_incomplete" in g for g in doc["gaps"])


def test_di02_bare_import_and_local_same_short_name_call_distinct_from_qualified_calls(
    tmp_path: Path,
) -> None:
    db_src = tmp_path / "raw-di02" / "osv.sqlite"
    _build_osv_sqlite(
        db_src,
        [
            {
                "id": "PYSEC-di02-pkg",
                "affected": [
                    {
                        "package": {"ecosystem": "PyPI", "name": "pkg"},
                        "versions": ["1.0.0"],
                        "ecosystem_specific": {
                            "imports": [
                                {"path": "pkg", "symbols": ["parse"]},
                                {"path": "pkg.sub", "symbols": ["decode"]},
                            ]
                        },
                    }
                ],
            }
        ],
    )
    pinned = _pin(tmp_path / "feed-di02", db_src)
    deps = [{"dependency_id": "dep-pkg", "name": "pkg", "version": "1.0.0", "purl": "pkg:pypi/pkg@1.0.0"}]

    # Case 1: local function parse() without importing pkg at all -> unknown (not symbol_reachable, not imported)
    t_no_import = tmp_path / "t_no_import"
    t_no_import.mkdir()
    (t_no_import / "app.py").write_text("def parse(x):\n    return x\n\nparse('safe')\n", encoding="utf-8")
    doc_no_imp = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT, repository_root=ROOT, run_root=tmp_path / "r1",
        target_root=t_no_import, partition_files=_files(t_no_import, ["app.py"]),
        dependencies=deps, osv_snapshot=pinned,
    )
    assert doc_no_imp["advisories"][0]["reachability"] == REACHABILITY_UNKNOWN
    assert doc_no_imp["advisories"][0]["call_sites"] == []

    # Case 2: bare module import + local function parse() call -> package_imported ONLY
    t_bare = tmp_path / "t_bare"
    t_bare.mkdir()
    (t_bare / "app.py").write_text(
        "import pkg\ndef parse(x):\n    return x\n\nparse('local')\n",
        encoding="utf-8",
    )
    doc_bare = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT, repository_root=ROOT, run_root=tmp_path / "r2",
        target_root=t_bare, partition_files=_files(t_bare, ["app.py"]),
        dependencies=deps, osv_snapshot=pinned,
    )
    assert doc_bare["advisories"][0]["reachability"] == REACHABILITY_IMPORTED
    assert [s["kind"] for s in doc_bare["advisories"][0]["call_sites"]] == ["package_import"]

    # Case 3: qualified pkg.parse() and multi-submodule pkg.sub.decode() calls -> symbol_reachable
    t_qual = tmp_path / "t_qual"
    t_qual.mkdir()
    (t_qual / "app.py").write_text(
        "import pkg.sub\nimport pkg.other\nfrom pkg import parse\n\nparse('a')\npkg.sub.decode('b')\n",
        encoding="utf-8",
    )
    doc_qual = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT, repository_root=ROOT, run_root=tmp_path / "r3",
        target_root=t_qual, partition_files=_files(t_qual, ["app.py"]),
        dependencies=deps, osv_snapshot=pinned,
    )
    adv_qual = doc_qual["advisories"][0]
    assert adv_qual["reachability"] == REACHABILITY_SYMBOL
    assert [(s["line"], s["symbol"], s["kind"]) for s in adv_qual["call_sites"]] == [
        (5, "parse", "symbol_call"),
        (6, "decode", "symbol_call"),
    ]


def test_di03_ecosystem_isolation_and_fixed_version_upper_bounds(tmp_path: Path) -> None:
    db_src = tmp_path / "raw-di03" / "osv.sqlite"
    _build_osv_sqlite(
        db_src,
        [
            {
                "id": "GHSA-npm-debug",
                "aliases": ["CVE-2026-3001"],
                "affected": [
                    {
                        "package": {"ecosystem": "npm", "name": "debug"},
                        "ranges": [
                            {
                                "type": "SEMVER",
                                "events": [{"introduced": "4.0.0"}, {"fixed": "4.3.4"}],
                            }
                        ],
                    }
                ],
            },
            {
                "id": "PYSEC-pypi-jinja2",
                "aliases": ["CVE-2026-3002"],
                "affected": [
                    {
                        "package": {"ecosystem": "PyPI", "name": "jinja2"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [{"introduced": "3.0.0"}, {"fixed": "3.1.3"}],
                            }
                        ],
                    }
                ],
            },
        ],
    )
    feed_root = tmp_path / "feed-di03"
    published = publish_snapshot(
        feed_root,
        feed_id="osv",
        schema="appsec-review/osv-snapshot/1",
        files={"index/osv.sqlite": db_src},
        manifest_fields={"ecosystems": ["npm", "PyPI", "crates.io"]},
    )
    pinned = {
        "feed_id": "osv",
        "snapshot_id": published["snapshot_id"],
        "manifest_sha256": published["manifest_sha256"],
        "directory": str(feed_root / "snapshots" / published["snapshot_id"]),
    }

    dependencies = [
        # Foreign ecosystems sharing package name "debug" must NEVER bind to npm GHSA-npm-debug:
        {"dependency_id": "cargo-debug", "name": "debug", "version": "4.3.1", "purl": "pkg:cargo/debug@4.3.1"},
        {"dependency_id": "pypi-debug", "name": "debug", "version": "4.3.1", "purl": "pkg:pypi/debug@4.3.1"},
        {"dependency_id": "cpp-debug", "name": "debug", "version": "4.3.1", "ecosystem": "c_cpp"},
        # Fixed/patched npm & PyPI versions (>= fixed, with and without v-prefix) must NOT match:
        {"dependency_id": "npm-fixed-exact", "name": "debug", "version": "4.3.4", "purl": "pkg:npm/debug@4.3.4"},
        {"dependency_id": "npm-fixed-v", "name": "debug", "version": "v4.3.5", "purl": "pkg:npm/debug@v4.3.5"},
        {"dependency_id": "pypi-fixed", "name": "jinja2", "version": "3.1.3", "purl": "pkg:pypi/jinja2@3.1.3"},
        # Vulnerable v-prefixed & pre-release (< fixed) versions MUST match:
        {"dependency_id": "npm-vuln-v", "name": "debug", "version": "v4.3.1", "purl": "pkg:npm/debug@v4.3.1"},
        {"dependency_id": "npm-vuln-rc", "name": "debug", "version": "4.3.4-beta.1", "purl": "pkg:npm/debug@4.3.4-beta.1"},
        {"dependency_id": "pypi-vuln-rc", "name": "jinja2", "version": "3.1.3rc1", "purl": "pkg:pypi/jinja2@3.1.3rc1"},
        # Unknown / constraint versions must NOT be marked affected AND must emit explicit gaps (never clean):
        {"dependency_id": "npm-unknown", "name": "debug", "version": "unknown", "ecosystem": "npm"},
        {"dependency_id": "npm-constraint", "name": "debug", "version": ">=4.0.0", "ecosystem": "npm"},
    ]
    scanner_advisories = [
        # Scanner false hit on fixed version (>= fixed_version) must NOT bind as vulnerable:
        {
            "advisory": "CVE-2026-3099",
            "package": "debug",
            "version": "4.3.4",
            "purl": "pkg:npm/debug@4.3.4",
            "ecosystem": "npm",
            "fixed_version": "4.3.4",
        },
        # Unversioned scanner range advisory for npm debug (< 4.3.4) binds ONLY vulnerable npm instances,
        # never foreign cargo/pypi/c_cpp debug and never fixed 4.3.4/v4.3.5, while recording unknown gap:
        {
            "advisory": "CVE-2026-3100",
            "package": "debug",
            "ecosystem": "npm",
            "fixed_version": "4.3.4",
        },
    ]

    doc = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT,
        repository_root=ROOT,
        run_root=tmp_path / "run-di03",
        target_root=None,
        dependencies=dependencies,
        scanner_advisories=scanner_advisories,
        osv_snapshot=pinned,
    )
    matched_dep_ids = {dep_id for adv in doc["advisories"] for dep_id in adv["dependency_ids"]}
    assert matched_dep_ids == {"npm-vuln-v", "npm-vuln-rc", "pypi-vuln-rc"}
    assert matched_dep_ids.isdisjoint({
        "cargo-debug", "pypi-debug", "cpp-debug",
        "npm-fixed-exact", "npm-fixed-v", "pypi-fixed",
        "npm-unknown", "npm-constraint",
    })
    assert not any(adv["advisory_id"] == "CVE-2026-3099" for adv in doc["advisories"])
    assert "osv_dependency_identity_incomplete:npm-unknown" in doc["gaps"]
    assert "osv_dependency_identity_incomplete:npm-constraint" in doc["gaps"]
    assert any("sca_version_uncomparable:CVE-2026-3100:debug" in g for g in doc["gaps"])
    assert doc["coverage"] == "partial"


def _order(ecosystem, *versions):
    """Every version is older than each later one, in both directions."""
    for index, older in enumerate(versions):
        for newer in versions[index + 1:]:
            pair = (_compare_ecosystem_versions(older, newer, ecosystem), _compare_ecosystem_versions(newer, older, ecosystem))
            assert pair == (-1, 1), (older, newer)


def test_maven_versions_follow_comparable_version():
    # The first two lists and the equal pairs are those of Maven's own ComparableVersionTest.
    _order("Maven", *"""1-alpha2snapshot 1-alpha2 1-alpha-123 1-beta-2 1-beta123 1-m2 1-m11 1-rc 1-cr2 1-rc123
        1-SNAPSHOT 1 1-sp 1-sp2 1-sp123 1-abc 1-def 1-pom-1 1-1-snapshot 1-1 1-2 1-123""".split())
    _order("Maven", *"""2.0 2.0.a 2-1 2.0.2 2.0.123 2.1.0 2.1-a 2.1b 2.1-c 2.1-1 2.1.0.1 2.2 2.123 11.a2 11.a11 11.b2
        11.b11 11.m2 11.m11 11 11.a 11b 11c 11m""".split())
    _order("Maven", "1.0-rc1-SNAPSHOT", "1.0-rc1", "1.0", "1.0-jre", "1.0-redhat-1", "1.0-1", "1.0.1")
    for left, right in (("1", "1.0.0"), ("1", "1-0"), ("1a", "1.0.0-a"), ("1", "1ga"), ("1", "1-FINAL"), ("1cr", "1rc"),
                        ("1a1", "1-alpha-1"), ("1m3", "1-milestone-3"), ("2-x", "2.0.x"), ("1.0-r5", "1.0-r5")):
        assert _compare_ecosystem_versions(left, right, "Maven") == 0, (left, right)


def test_other_package_ecosystems_keep_their_own_qualifier_order():
    _order("RubyGems", "1.0.0-rc.1", "1.0", "1.0.0.1", "1.1.a2", "1.1.a10", "1.1")
    _order("NuGet", "1.0.0-alpha", "1.0.0-final", "1.0.0-rc.2", "1.0.0-rc.10", "1.0.0-sp1", "1.0", "1.0.0.1")
    _order("Packagist", "1.0-dev", "1.0-alpha2", "v1.0.0-beta", "1.0.0-RC1", "1.0.0", "1.0-p1", "1.0.1")
    _order("CRAN", "1.0", "1.0-1", "1.0-10", "1.1")
    _order("Hackage", "1.0", "1.0.0", "1.0.10", "1.1")
    assert _compare_ecosystem_versions("1.0.0+build1", "1.0", "NuGet") == 0
    assert _compare_ecosystem_versions("1.0-odd", "1.0", "Packagist") is None


@pytest.mark.parametrize("version,introduced,fixed,expected", [
    ("10.0-jre", "10.0", "32.0", "affected"),
    ("1.0-1", "1.0", "1.1", "affected"),
    ("1.0-redhat-1", "1.0", "1.1", "affected"),
    ("1.0-rc1-SNAPSHOT", "0", "1.0-rc1", "affected"),
    ("1.3.1-vendor-1", "0", "1.3.1", "not_affected"),
])
def test_maven_repackaged_release_is_placed_after_its_release(version, introduced, fixed, expected):
    ranges = [{"type": "ECOSYSTEM", "events": [{"introduced": introduced}, {"fixed": fixed}]}]
    assert _evaluate_advisory_version_bounds(version, "Maven", ranges=ranges) == (expected, [])


@pytest.mark.parametrize("version", ["${revision}", "1.0,2", "[1.0]", "1.0 beta", "1.0\u00e9", "RELEASE", "1" * 300],
                         ids=["property", "comma", "range", "space", "non-ascii", "word", "overlong"])
def test_maven_text_that_is_no_version_is_undetermined(version):
    ranges = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0"}]}]
    assert _evaluate_advisory_version_bounds(version, "Maven", ranges=ranges) == (
        "undetermined", ["version_unparseable:Maven"])


def _known(tmp_path, records, *, scanners=(), native=(), version="1.0", settings=None):
    """The rows for one Python package that OSV ``records``, scanners and the NVD lookup report on."""
    database = tmp_path / "build.sqlite"
    _build_osv_sqlite(database, [
        {**record, "affected": [{"package": {"ecosystem": "PyPI", "name": "danger"}, "versions": [version]}]}
        for record in records])
    document = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT, repository_root=ROOT, run_root=tmp_path / "run", target_root=None,
        dependencies=[{"dependency_id": "dep-1", "name": "danger", "version": version, "ecosystem": "PyPI",
                       "purl": f"pkg:pypi/danger@{version}"}],
        scanner_advisories=[{"package": "danger", "version": version, "ecosystem": "PyPI", "scanner": "scan", **item}
                            for item in scanners],
        native_advisory_matches=[{"name": "danger", "version": version, "ecosystem": "PyPI", "archive": True,
                                  "dependency_ids": ["dep-1"], "purl": None, **item} for item in native],
        osv_snapshot=_pin(tmp_path / "feed", database), settings=settings)
    schema = json.loads((ROOT / "docs/schemas/dependency-intelligence/sca-reachability.schema.json").read_text())
    jsonschema.validate(document, schema)
    return document


def _severity(label):
    return {"database_specific": {"severity": label}}


def test_one_vulnerability_under_several_ids_is_one_row(tmp_path):
    document = _known(tmp_path, [
        {"id": "GHSA-aaaa-aaaa-aaaa", "aliases": ["CVE-2020-0001", "PYSEC-2020-1"], **_severity("MODERATE")},
        {"id": "PYSEC-2020-1", "aliases": ["GHSA-aaaa-aaaa-aaaa"]},
        {"id": "PYSEC-2020-2", "aliases": ["SNYK-2"]}, {"id": "GHSA-bbbb-bbbb-bbbb", "aliases": ["SNYK-2"]},
        {"id": "GHSA-cccc-cccc-cccc", "aliases": ["CVE-2020-0003"]},
    ], scanners=[{"advisory": "CVE-2020-0001", "severity": "CRITICAL", "version": "v1.0"},
                 {"advisory": "VENDOR-7", "aliases": ["CVE-2020-0003"], "severity": "low"}])
    rows = {row["advisory_id"]: row for row in document["advisories"]}
    assert list(rows) == ["CVE-2020-0001", "CVE-2020-0003", "GHSA-bbbb-bbbb-bbbb"]
    first = rows["CVE-2020-0001"]
    assert first["aliases"] == ["GHSA-aaaa-aaaa-aaaa", "PYSEC-2020-1"] and first["cve_ids"] == ["CVE-2020-0001"]
    assert first["match_sources"] == ["osv-index", "scan"] and first["severity"] == "CRITICAL"
    assert first["package_version"] == "1.0" and first["dependency_ids"] == ["dep-1"]
    assert rows["CVE-2020-0003"]["aliases"] == ["GHSA-cccc-cccc-cccc", "VENDOR-7"]
    assert rows["GHSA-bbbb-bbbb-bbbb"]["aliases"] == ["PYSEC-2020-2", "SNYK-2"]
    assert document["telemetry"]["advisories_matched"] == 3


def test_scanner_row_with_only_a_package_name_joins_the_package_the_index_matched(tmp_path):
    bare = {"version": None, "ecosystem": None, "severity": "UNKNOWN"}
    document = _known(tmp_path, [{"id": "GHSA-aaaa-aaaa-aaaa", "aliases": ["CVE-2020-0001"], **_severity("HIGH")}],
                      scanners=[{**bare, "advisory": "GHSA-aaaa-aaaa-aaaa"},
                                {**bare, "advisory": "GHSA-dddd-dddd-dddd"},
                                {**bare, "advisory": "GHSA-aaaa-aaaa-aaaa", "package": "other"}])
    rows = {(row["advisory_id"], row["package_name"]): row for row in document["advisories"]}
    assert len(rows) == len(document["advisories"]) == 3
    known = rows["GHSA-aaaa-aaaa-aaaa", "danger"]
    assert known["match_sources"] == ["osv-index", "scan"] and known["severity"] == "HIGH"
    assert known["dependency_ids"] == ["dep-1"] and known["package_version"] == "1.0"
    unresolved = {key for key, row in rows.items() if not row["dependency_ids"]}
    assert unresolved == {("GHSA-dddd-dddd-dddd", "danger"), ("GHSA-aaaa-aaaa-aaaa", "other")}
    assert sorted(gap for gap in document["gaps"] if gap.startswith("sca_dependency_binding_unresolved")) == [
        "sca_dependency_binding_unresolved:GHSA-aaaa-aaaa-aaaa:other",
        "sca_dependency_binding_unresolved:GHSA-dddd-dddd-dddd:danger"]


@pytest.mark.parametrize("ecosystem,kind,owned,fork,short", [
    ("Maven", "maven", "org.example:codec", "io.fork:codec", "codec"),
    ("npm", "npm", "@example/codec", "@fork/codec", "codec"),
    ("Packagist", "composer", "example/codec", "fork/codec", "codec"),
    ("Go", "golang", "example.org/team/codec", "example.org/fork/codec", "codec"),
])
def test_scanner_row_that_states_a_group_joins_only_the_package_of_that_group(tmp_path, ecosystem, kind, owned,
                                                                             fork, short):
    """One advisory lists a library and its fork; only the library is a dependency."""
    database = tmp_path / "build.sqlite"
    _build_osv_sqlite(database, [{"id": "GHSA-aaaa-aaaa-aaaa", "affected": [
        {"package": {"ecosystem": ecosystem, "name": name}, "versions": ["1.0"]} for name in (owned, fork)]}])

    def evaluate(stated: str, root: str) -> dict:
        return evaluate_sca_reachability(
            source_fingerprint=SNAPSHOT, repository_root=ROOT, run_root=tmp_path / root / "run", target_root=None,
            dependencies=[{"dependency_id": "dep-1", "name": owned, "version": "1.0", "ecosystem": ecosystem,
                           "purl": f"pkg:{kind}/{owned.replace(':', '/').replace('@', '%40')}@1.0"}],
            scanner_advisories=[{"package": stated, "version": None, "ecosystem": None, "scanner": "scan",
                                 "advisory": "GHSA-aaaa-aaaa-aaaa"}],
            osv_snapshot=_pin(tmp_path / root / "feed", database))

    path = owned.replace(":", "/")
    same = [owned, short, owned.upper(), f"pkg:{kind}/{path.upper()}", f"pkg:{kind}/{path}@1.0?type=x"]
    for index, stated in enumerate([*same, path]):
        [row] = evaluate(stated, f"joined{index}")["advisories"]
        assert row["package_name"] == owned and row["match_sources"] == ["osv-index", "scan"]
    other = "pypi" if kind != "pypi" else "npm"
    for index, stated in enumerate([fork, fork.upper(), f"pkg:{kind}/{fork.replace(':', '/')}@1.0",
                                    f"pkg:{kind}/{path}@2.0", f"pkg:{other}/{path}@1.0"]):
        document = evaluate(stated, f"apart{index}")
        assert {(row["package_name"], tuple(row["dependency_ids"])) for row in document["advisories"]} == {
            (owned, ("dep-1",)), (stated, ())}
        assert f"sca_dependency_binding_unresolved:GHSA-aaaa-aaaa-aaaa:{stated}" in document["gaps"]


@pytest.mark.parametrize("row", [
    {"version": "1.0", "ecosystem": "Go"},
    {"version": "1.0", "purl": "pkg:golang/example.org/team/codec@1.0"},
    {"ecosystem": "Go", "fixed_versions": ["2.0"]},
    {"purl": "pkg:golang/example.org/team/codec", "fixed_versions": ["2.0"]},
])
@pytest.mark.parametrize("names,expected", [
    (["example.org/Team/codec"], {("example.org/Team/codec", ("dep-0",))}),
    # Which of the two the row means is unknown, so it binds to neither.
    (["example.org/Team/codec", "example.org/TEAM/codec"], {("example.org/team/codec", ())}),
])
def test_scanner_row_that_states_an_ecosystem_joins_the_one_name_that_differs_only_in_case(tmp_path, row, names,
                                                                                          expected):
    document = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT, repository_root=ROOT, run_root=tmp_path / "run", target_root=None,
        dependencies=[{"dependency_id": f"dep-{index}", "name": name, "version": "1.0", "ecosystem": "Go",
                       "purl": f"pkg:golang/{name}@1.0"} for index, name in enumerate(names)],
        scanner_advisories=[{"package": "example.org/team/codec", "scanner": "scan",
                             "advisory": "GHSA-aaaa-aaaa-aaaa", **row}])
    assert {(item["package_name"], tuple(item["dependency_ids"])) for item in document["advisories"]} == expected
    assert any(gap.startswith("sca_dependency_binding_unresolved") for gap in document["gaps"]) == (len(names) > 1)


def test_record_listing_two_cves_supports_both_and_joins_neither(tmp_path):
    both = {"id": "GHSA-aaaa-aaaa-aaaa", "aliases": ["CVE-2020-0001", "CVE-2020-0002"], **_severity("CRITICAL")}
    [alone] = _known(tmp_path / "a", [both])["advisories"]
    assert (alone["advisory_id"], alone["cve_ids"]) == ("GHSA-aaaa-aaaa-aaaa", ["CVE-2020-0001", "CVE-2020-0002"])
    rows = _known(tmp_path / "b", [both, {"id": "CVE-2020-0001", **_severity("LOW")},
                                   {"id": "PYSEC-2020-9", "aliases": ["GHSA-aaaa-aaaa-aaaa"]}])
    found = {row["advisory_id"]: row for row in rows["advisories"]}
    assert {key: row["cve_ids"] for key, row in found.items()} == {
        "CVE-2020-0001": ["CVE-2020-0001"], "CVE-2020-0002": ["CVE-2020-0002"]}
    assert all("GHSA-aaaa-aaaa-aaaa" in row["aliases"] for row in found.values())
    # The joint record's severity does not say which of the two it rates, so a record about one of them wins.
    assert (found["CVE-2020-0001"]["severity"], found["CVE-2020-0002"]["severity"]) == ("LOW", "CRITICAL")


def test_record_related_to_two_vulnerabilities_joins_neither(tmp_path):
    rows = _known(tmp_path, [
        {"id": "GHSA-aaaa-aaaa-aaaa", "aliases": ["CVE-2020-0001"]},
        {"id": "GHSA-bbbb-bbbb-bbbb", "aliases": ["CVE-2020-0002"]},
        {"id": "PYSEC-2020-9", "aliases": ["GHSA-aaaa-aaaa-aaaa", "GHSA-bbbb-bbbb-bbbb"]}])["advisories"]
    assert [row["advisory_id"] for row in rows] == ["GHSA-aaaa-aaaa-aaaa", "GHSA-bbbb-bbbb-bbbb", "PYSEC-2020-9"]


@pytest.mark.parametrize("osv,expected", [(None, "HIGH"), ("LOW", "HIGH"), ("CRITICAL", "CRITICAL")])
def test_nvd_severity_fills_or_raises_the_osv_severity(tmp_path, osv, expected):
    record = {"id": "GHSA-aaaa-aaaa-aaaa", "aliases": ["CVE-2020-0001"], **(_severity(osv) if osv else {})}
    [row] = _known(tmp_path, [record], native=[{"cve_id": "CVE-2020-0001", "severity": "HIGH"}])["advisories"]
    assert row["severity"] == expected and row["match_sources"] == ["native-advisory-lookup", "osv-index"]


def test_advisory_limit_counts_vulnerabilities_not_their_names(tmp_path):
    records = [{"id": f"GHSA-aaaa-aaaa-000{index}", "aliases": [f"CVE-2020-000{index}"]} for index in range(3)]
    scanners = [{"advisory": f"CVE-2020-000{index}"} for index in range(3)]
    document = _known(tmp_path / "a", records, scanners=scanners, settings=DependencyIntelligenceSettings(max_advisories=3))
    assert len(document["advisories"]) == 3 and not any("truncated" in gap for gap in document["gaps"])
    document = _known(tmp_path / "b", records[:1], scanners=scanners, settings=DependencyIntelligenceSettings(max_advisories=1))
    assert [row["cve_ids"] for row in document["advisories"]] == [["CVE-2020-0000"]]
    assert "sca_advisories_truncated:omitted=2" in document["gaps"]
