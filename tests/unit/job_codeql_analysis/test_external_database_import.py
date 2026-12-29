"""Focused unit tests for imported cross-host (Windows/POSIX) finalized CodeQL databases."""

from __future__ import annotations

from dataclasses import asdict, replace
import json
from pathlib import Path
import shutil
from types import SimpleNamespace
from typing import Any
import zipfile

import pytest
import tomllib

from appsec_review.codeql.runtime import CodeQLImage, EXPORT_MANIFEST_NAME, EXPORT_MANIFEST_SCHEMA, load_asset_lock
from appsec_review.config import load_config
from appsec_review.config.assurance import ComponentReleases
from appsec_review.config.codeql import ExternalCodeQLDatabase, parse_codeql_settings
from appsec_review.jobs.job_codeql_analysis import job as job_mod
from appsec_review.jobs.job_codeql_analysis import source_coverage
from appsec_review.jobs.job_codeql_analysis.job import (
    FrameworkIntegrityError,
    _database_one,
    _export_one,
    _normalize_one,
    _scope_from,
    _scope_runtime_environment,
    _validate_scope_assets,
    external_input_identity,
)
from appsec_review.jobs.job_codeql_analysis.planning import build_codeql_plan
from appsec_review.jobs.job_codeql_analysis.sarif import map_location, normalize_sarif
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.shared import SharedArtifacts, publication_scope_for_owner


REPO_ROOT = Path(__file__).resolve().parents[3]
SOURCE_IMAGE_ID = "sha256:" + "3" * 64
WINDOWS_PREFIX = r"D:\Projects\SampleEngine\code"
WINDOWS_FILE_URI_BASE = "file:///D:/Projects/SampleEngine/code/"


class _DummyEvents:
    def __init__(self) -> None:
        self.items: list[tuple[str, dict[str, Any]]] = []

    def write(self, event_type: str, **payload: Any) -> None:
        self.items.append((event_type, payload))


def _raw_codeql_toml_settings() -> dict[str, Any]:
    doc = tomllib.loads((REPO_ROOT / "appsec-review.toml").read_text(encoding="utf-8"))
    raw = json.loads(json.dumps(doc["jobs"]["job_codeql_analysis"]["settings"]))
    raw["source_image_id"] = SOURCE_IMAGE_ID
    raw["preinstalled_runtimes"] = []
    return raw


def _write_synthetic_codeql_db(
    db_dir: Path,
    *,
    archived_entries: tuple[str, ...] = (
        "D_/Projects/SampleEngine/code/src/net.cpp",
        "D_/Projects/SampleEngine/code/include/net.h",
    ),
    source_location_prefix: str | None = WINDOWS_PREFIX,
    language: str = "cpp",
    finalized: bool | None = True,
    finalized_key: str = "finalised",
    in_progress: bool | None = None,
) -> Path:
    if db_dir.exists():
        shutil.rmtree(db_dir)
    db_dir.mkdir(parents=True, exist_ok=True)
    yml_lines = ["---"]
    if source_location_prefix is not None:
        yml_lines.append(f"sourceLocationPrefix: {source_location_prefix}")
    yml_lines.append(f"primaryLanguage: {language}")
    if in_progress is not None:
        yml_lines.append(f"inProgress: {'true' if in_progress else 'false'}")
    if finalized is not None:
        yml_lines.append(f"{finalized_key}: {'true' if finalized else 'false'}")
    (db_dir / "codeql-database.yml").write_text("\n".join(yml_lines) + "\n", encoding="utf-8")
    with zipfile.ZipFile(db_dir / "src.zip", "w") as archive:
        for entry in archived_entries:
            archive.writestr(entry, "int sample() { return 0; }\n")
    lang_db = db_dir / f"db-{language}" / "default"
    lang_db.mkdir(parents=True, exist_ok=True)
    (db_dir / f"db-{language}" / f"semmlecode.{language}.dbscheme").write_text("// scheme\n", encoding="utf-8")
    (lang_db / "files.rel").write_bytes(b"\x01\x02\x03\x04")
    return db_dir


def _make_import_unit(
    tmp_path: Path,
    *,
    external_databases: tuple[ExternalCodeQLDatabase, ...],
    database_file_limit: int = 0,
    database_bytes_limit: int = 0,
) -> tuple[Any, Path, Path]:
    repo_root = tmp_path / "repo"
    (repo_root / "containers" / "tools" / "codeql").mkdir(parents=True, exist_ok=True)
    (repo_root / "containers" / "tools" / "codeql" / "assets.lock.json").write_bytes(
        (REPO_ROOT / "containers" / "tools" / "codeql" / "assets.lock.json").read_bytes()
    )
    shutil.copytree(
        REPO_ROOT / "rules" / "codeql-graph-export" / "cpp",
        repo_root / "rules" / "codeql-graph-export" / "cpp",
    )
    for fname in ("columns.json", "catalog.json"):
        shutil.copy2(
            REPO_ROOT / "rules" / "codeql-graph-export" / fname,
            repo_root / "rules" / "codeql-graph-export" / fname,
        )
    (repo_root / "data" / "codeql-imports").mkdir(parents=True, exist_ok=True)

    run_root = tmp_path / "run-1"
    attempt_root = run_root / "jobs" / "job_codeql_analysis" / "default" / "attempt_0001"
    unit_root = attempt_root / "units" / "execution.scopes"
    metadata_root = tmp_path / "meta"
    target_root = tmp_path / "target"
    for directory in (run_root, attempt_root, unit_root, metadata_root, target_root):
        directory.mkdir(parents=True, exist_ok=True)

    cfg = load_config(REPO_ROOT / "appsec-review.toml")
    base_settings = cfg.job("job_codeql_analysis").typed_settings
    typed = replace(
        base_settings,
        source_image_id=SOURCE_IMAGE_ID,
        preinstalled_runtimes=(),
        external_databases=external_databases,
        database_file_limit=database_file_limit,
        database_bytes_limit=database_bytes_limit,
    )
    releases = ComponentReleases(
        values={
            "platform": "rel-1",
            "build_toolchain": "rel-1",
            "codeql": "rel-2.27.0",
            "codeql_runner": "rel-runner-1",
            "extractor_cpp": "rel-cpp-1",
            "export_cpp": "rel-exp-cpp-1",
            "query_cpp_default": "rel-q-1",
            "codeql_normalizer": "rel-norm-1",
        }
    )
    policy = replace(cfg.review_policy, releases=releases)
    job_ctx = SimpleNamespace(
        run_id="run-1",
        attempt_id="attempt_0001",
        run_root=run_root,
        attempt_root=attempt_root,
        repository_root=repo_root,
        metadata_root=metadata_root,
        target_root=target_root,
        source_fingerprint="snap-ext-1",
        config=SimpleNamespace(typed_settings=typed),
        review_policy=policy,
        events=_DummyEvents(),
        tools=SimpleNamespace(enable_swift=False),
    )
    unit = SimpleNamespace(
        unit_id="execution.scopes",
        unit_root=unit_root,
        job=job_ctx,
        output=lambda _uid: {"upstream_manifests": ()},
    )
    return unit, repo_root, target_root


def test_parse_codeql_settings_validates_single_and_dual_external_databases() -> None:
    base = _raw_codeql_toml_settings()
    assert parse_codeql_settings(base).external_databases == ()

    single = parse_codeql_settings({
        **base,
        "external_databases": [{"language": "cpp", "path": "data/codeql-imports/engine-client"}],
    })
    assert single.external_databases == (
        ExternalCodeQLDatabase(
            id="cpp-1",
            language="cpp",
            path="data/codeql-imports/engine-client",
            root=".",
            source_prefix=None,
        ),
    )

    dual = parse_codeql_settings({
        **base,
        "external_databases": [
            {
                "id": "engine-client",
                "language": "cpp",
                "path": "data/codeql-imports/engine-client",
                "root": ".",
                "source_prefix": WINDOWS_PREFIX,
            },
            {
                "id": "engine-server",
                "language": "cpp",
                "path": "data/codeql-imports/engine-server",
                "root": "server",
            },
        ],
    })
    assert [item.id for item in dual.external_databases] == ["engine-client", "engine-server"]
    assert dual.external_databases[0].source_prefix == WINDOWS_PREFIX
    assert dual.external_databases[1].root == "server"


@pytest.mark.parametrize(
    ("bad_entry", "match"),
    [
        ({"id": "client", "language": "cpp", "path": "../data/db"}, "under data/"),
        ({"id": "client", "language": "cpp", "path": "data/../secret/db"}, "under data/"),
        ({"id": "client", "language": "cpp", "path": "/opt/app/data/db"}, "under data/"),
        ({"id": "client", "language": "cpp", "path": r"D:\Projects\SampleEngine\db"}, "under data/"),
        ({"id": "client", "language": "cpp", "path": "other/codeql-imports/db"}, "under data/"),
        ({"id": "client", "language": "cpp", "path": "data"}, "under data/"),
        ({"id": "BAD_UPPER", "language": "cpp", "path": "data/codeql-imports/db"}, "id is invalid"),
        ({"id": "client", "language": "fortran", "path": "data/codeql-imports/db"}, "language is invalid"),
        ({"id": "client", "language": "cpp", "path": "data/db", "root": "../outside"}, "root is invalid"),
        ({"id": "client", "language": "cpp", "path": "data/db", "extra": True}, "unknown settings"),
    ],
    ids=[
        "dotdot-prefix",
        "dotdot-inside",
        "absolute-posix",
        "windows-drive",
        "outside-data",
        "bare-data-root",
        "invalid-id",
        "unknown-language",
        "traversal-root",
        "unknown-key",
    ],
)
def test_parse_codeql_settings_rejects_invalid_external_database_entries(
    bad_entry: dict[str, Any], match: str
) -> None:
    base = _raw_codeql_toml_settings()
    with pytest.raises(ValueError, match=match):
        parse_codeql_settings({**base, "external_databases": [bad_entry]})

    with pytest.raises(ValueError, match="duplicate"):
        parse_codeql_settings({
            **base,
            "external_databases": [
                {"id": "dup", "language": "cpp", "path": "data/codeql-imports/one"},
                {"id": "dup", "language": "cpp", "path": "data/codeql-imports/two"},
            ],
        })


def test_windows_src_zip_and_imported_source_coverage_classification(tmp_path: Path) -> None:
    db_dir = _write_synthetic_codeql_db(
        tmp_path / "win-db",
        archived_entries=(
            "D_/Projects/SampleEngine/code/src/net.cpp",
            "D_/Projects/SampleEngine/code/include/net.h",
            "C_/Program Files/Microsoft Visual Studio/2022/VC/include/vector",
        ),
        source_location_prefix=WINDOWS_PREFIX,
    )
    assert source_coverage.database_source_location_prefix(db_dir) == WINDOWS_PREFIX
    archived = source_coverage.archived_files(db_dir)
    assert archived == frozenset({"src/net.cpp", "include/net.h"})

    db_lower = _write_synthetic_codeql_db(
        tmp_path / "win-db-lower",
        archived_entries=("d_/Projects/SampleEngine/code/src/packet.cpp",),
        source_location_prefix=None,
    )
    assert source_coverage.archived_files(db_lower, source_prefix=WINDOWS_PREFIX) == frozenset(
        {"src/packet.cpp"}
    )

    plan = build_codeql_plan(
        source_fingerprint="snap-1",
        files=(
            {"path": "src/net.cpp", "sha256": "a" * 64, "size_bytes": 20},
            {"path": "src/server_only.cpp", "sha256": "b" * 64, "size_bytes": 20},
            {"path": "include/net.h", "sha256": "c" * 64, "size_bytes": 20},
        ),
        receipts=(),
        supported_extractors=("cpp",),
        source_image_id=SOURCE_IMAGE_ID,
        external_databases=(
            ExternalCodeQLDatabase(id="engine-client", language="cpp", path="data/codeql-imports/engine-client"),
        ),
    )
    scope, = plan.scopes
    expected = source_coverage.expected_files(scope, None, lambda _id: {})
    assert expected.basis == source_coverage.SOURCE_FILES
    assert expected.list_complete is False
    assert expected.paths == frozenset({"src/net.cpp", "src/server_only.cpp"})

    partial_rec = source_coverage.database_record(scope, expected, archived, lambda _p: True)
    assert partial_rec["status"] == source_coverage.PARTIAL
    assert partial_rec["missing_paths"] == ["src/server_only.cpp"]
    assert partial_rec["not_compiled"] == 0
    gaps = source_coverage.database_gaps(scope, partial_rec)
    assert len(gaps) == 1 and "src/server_only.cpp" in gaps[0]

    missing_rec = source_coverage.database_record(
        scope, expected, frozenset({"unrelated/other.cpp"}), lambda _p: True
    )
    assert missing_rec["status"] == source_coverage.MISSING


def test_windows_srcroot_and_direct_file_uris_map_to_target_relative_paths() -> None:
    files = (
        {"path": "src/net.cpp", "sha256": "a" * 64, "size_bytes": 64},
        {"path": "include/net.h", "sha256": "b" * 64, "size_bytes": 32},
    )
    bases = {"%SRCROOT%": {"uri": WINDOWS_FILE_URI_BASE}}

    by_srcroot = map_location(
        {"artifactLocation": {"uri": "src/net.cpp", "uriBaseId": "%SRCROOT%"}, "region": {"startLine": 12}},
        files=files,
        root=".",
        uri_bases=bases,
    )
    assert (by_srcroot.path, by_srcroot.file_sha256, by_srcroot.confidence, by_srcroot.ambiguous) == (
        "src/net.cpp",
        "a" * 64,
        1.0,
        False,
    )

    by_direct_uri = map_location(
        {
            "artifactLocation": {"uri": "file:///D:/Projects/SampleEngine/code/src/net.cpp"},
            "region": {"startLine": 25},
        },
        files=files,
        root=".",
        source_prefixes=(WINDOWS_PREFIX,),
    )
    assert (by_direct_uri.path, by_direct_uri.file_sha256, by_direct_uri.confidence, by_direct_uri.ambiguous) == (
        "src/net.cpp",
        "a" * 64,
        1.0,
        False,
    )

    sarif_doc = {
        "version": "2.1.0",
        "runs": [
            {
                "originalUriBaseIds": bases,
                "tool": {"driver": {"rules": [{"id": "cpp/unbounded-write"}]}},
                "results": [
                    {
                        "ruleId": "cpp/unbounded-write",
                        "message": {"text": "Potential buffer overflow"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/net.cpp", "uriBaseId": "%SRCROOT%"},
                                    "region": {"startLine": 12, "startColumn": 5},
                                }
                            }
                        ],
                        "codeFlows": [
                            {
                                "threadFlows": [
                                    {
                                        "locations": [
                                            {
                                                "location": {
                                                    "message": {"text": "header source"},
                                                    "physicalLocation": {
                                                        "artifactLocation": {
                                                            "uri": "file:///D:/Projects/SampleEngine/code/include/net.h"
                                                        },
                                                        "region": {"startLine": 4},
                                                    },
                                                }
                                            },
                                            {
                                                "location": {
                                                    "message": {"text": "system header step"},
                                                    "physicalLocation": {
                                                        "artifactLocation": {
                                                            "uri": "file:///C:/Program%20Files/Microsoft%20Visual%20Studio/2022/VC/Tools/MSVC/include/vcruntime_string.h"
                                                        },
                                                        "region": {"startLine": 40},
                                                    },
                                                }
                                            },
                                            {
                                                "location": {
                                                    "message": {"text": "sink"},
                                                    "physicalLocation": {
                                                        "artifactLocation": {
                                                            "uri": "src/net.cpp",
                                                            "uriBaseId": "%SRCROOT%",
                                                        },
                                                        "region": {"startLine": 12},
                                                    },
                                                }
                                            },
                                        ]
                                    }
                                ]
                            }
                        ],
                    }
                ],
            }
        ],
    }
    observations, gaps = normalize_sarif(
        sarif_doc,
        files=files,
        root=".",
        query_identity="qid-win-cpp",
        result_limit=20,
        source_prefixes=(WINDOWS_PREFIX,),
    )
    assert gaps == []
    assert len(observations) == 1
    assert observations[0]["location"]["path"] == "src/net.cpp"
    assert observations[0]["location"]["file_sha256"] == "a" * 64
    assert observations[0]["location"]["confidence"] == 1.0
    assert observations[0]["flows"][0]["location"]["path"] == "include/net.h"
    assert observations[0]["flows"][0]["location"]["file_sha256"] == "b" * 64
    assert observations[0]["flows"][2]["location"]["path"] == "src/net.cpp"


def test_build_codeql_plan_creates_distinct_imported_scopes_without_false_gaps() -> None:
    files = (
        {"path": "src/client.cpp", "sha256": "1" * 64, "size_bytes": 50},
        {"path": "src/server.cpp", "sha256": "2" * 64, "size_bytes": 50},
        {"path": "include/shared.h", "sha256": "3" * 64, "size_bytes": 30},
    )
    ext_dbs = (
        ExternalCodeQLDatabase(id="engine-client", language="cpp", path="data/codeql-imports/engine-client"),
        ExternalCodeQLDatabase(id="engine-server", language="cpp", path="data/codeql-imports/engine-server"),
    )

    plan_no_receipt = build_codeql_plan(
        source_fingerprint="snap-dual",
        files=files,
        receipts=(),
        supported_extractors=("cpp",),
        source_image_id=SOURCE_IMAGE_ID,
        language_modes={"cpp": "build"},
        external_databases=ext_dbs,
    )
    assert plan_no_receipt.gaps == ()
    assert len(plan_no_receipt.scopes) == 2
    s1, s2 = plan_no_receipt.scopes
    assert s1.scope_id != s2.scope_id
    assert {s1.mode, s2.mode} == {"imported"}
    assert {s1.external_database_id, s2.external_database_id} == {"engine-client", "engine-server"}
    assert all(scope.build_unit_id is None and not scope.commands_permitted for scope in plan_no_receipt.scopes)

    serialized = plan_no_receipt.as_dict()
    restored = tuple(_scope_from(raw) for raw in serialized["scopes"])
    assert restored == plan_no_receipt.scopes

    windows_receipt = {
        "build_unit_id": "win-sln",
        "family": "native",
        "root": ".",
        "terminal_status": "SUCCEEDED",
        "workspace": "data/builds/win",
        "fingerprint": "fp-win",
        "recipe_identity": "rec-win",
        "dependency_identity": "dep-win",
        "image": {"image_id": SOURCE_IMAGE_ID, "executor_kind": "windows-container"},
        "recipe": {"configure_commands": [], "build_commands": [["msbuild"]]},
        "commands": [{"role": "build", "argv_sha256": "4" * 64}],
        "gaps": [],
    }
    plan_with_win = build_codeql_plan(
        source_fingerprint="snap-dual",
        files=files,
        receipts=(windows_receipt,),
        supported_extractors=("cpp",),
        source_image_id=SOURCE_IMAGE_ID,
        language_modes={"cpp": "build"},
        external_databases=ext_dbs,
    )
    assert plan_with_win.gaps == ()
    assert len(plan_with_win.scopes) == 2
    assert not any("Windows MSVC CodeQL extraction is not commissioned" in g for g in plan_with_win.gaps)
    assert not any("no matching accepted build receipt" in g for g in plan_with_win.gaps)


def _captured_plan(path: str):
    return build_codeql_plan(
        source_fingerprint="snap-captured",
        files=({"path": "src/client.cpp", "sha256": "1" * 64, "size_bytes": 50},),
        receipts=(),
        supported_extractors=("cpp",),
        source_image_id=SOURCE_IMAGE_ID,
        language_modes={"cpp": "build"},
        external_databases=({"id": "client", "language": "cpp", "path": path},),
    )


def test_build_codeql_plan_accepts_a_database_captured_by_this_runs_build() -> None:
    path = "run:jobs/job_project_build/default/attempt_0001/out/client/codeql-db"
    plan = _captured_plan(path)
    assert plan.gaps == ()
    assert [(scope.mode, scope.external_database_path) for scope in plan.scopes] == [("imported", path)]
    assert tuple(_scope_from(raw) for raw in plan.as_dict()["scopes"]) == plan.scopes


@pytest.mark.parametrize(
    "path",
    ("run:data/codeql-db", "run:jobs/../data/db", "run:/jobs/build/db", "run:jobs/build",
     "jobs/build/db", "run:jobs\\build\\db"),
    ids=("not-jobs", "parent", "absolute", "short", "no-prefix", "backslash"),
)
def test_build_codeql_plan_rejects_captured_paths_outside_the_runs_jobs(path: str) -> None:
    with pytest.raises(ValueError, match="external database path"):
        _captured_plan(path)


def test_database_one_import_accepts_finalized_db_and_rejects_unfinalized_symlinks_and_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ext_cfg = ExternalCodeQLDatabase(
        id="engine-client",
        language="cpp",
        path="data/codeql-imports/engine-client",
    )
    unit, repo_root, target_root = _make_import_unit(tmp_path, external_databases=(ext_cfg,))
    (target_root / "src").mkdir(parents=True, exist_ok=True)
    (target_root / "include").mkdir(parents=True, exist_ok=True)
    net_cpp = target_root / "src" / "net.cpp"
    net_h = target_root / "include" / "net.h"
    net_cpp.write_text("int send_packet() { return 42; }\n", encoding="utf-8")
    net_h.write_text("int send_packet();\n", encoding="utf-8")
    files = (
        {"path": "include/net.h", "sha256": file_sha256(net_h), "size_bytes": net_h.stat().st_size},
        {"path": "src/net.cpp", "sha256": file_sha256(net_cpp), "size_bytes": net_cpp.stat().st_size},
    )

    plan = build_codeql_plan(
        source_fingerprint="snap-ext-1",
        files=files,
        receipts=(),
        supported_extractors=("cpp",),
        source_image_id=SOURCE_IMAGE_ID,
        external_databases=(ext_cfg,),
    )
    scope, = plan.scopes
    settings = unit.job.config.typed_settings
    lock = load_asset_lock(repo_root)
    _validate_scope_assets(scope, settings, lock)
    assert _scope_runtime_environment(scope, {}, settings) == (
        settings.source_image_tag,
        settings.source_image_id,
        settings.runtime_user,
    )

    fake_image = CodeQLImage(
        schema="appsec-review/codeql-runtime-image/4",
        identity="5" * 64,
        source_image_id=settings.source_image_id,
        build_image_id=settings.source_image_id,
        build_image_tag=settings.source_image_tag,
        image_id=settings.source_image_id,
        image_tag=settings.source_image_tag,
        runtime_user=settings.runtime_user,
        component_release_id="rel-2.27.0",
        runner_release_id="rel-runner-1",
        reused=True,
        manifest_path=None,
        preparation_receipt=None,
        preinstalled=True,
        image_build_performed=False,
        runner_source="image",
    )
    monkeypatch.setattr(job_mod, "_resolve_image", lambda *_a, **_k: (fake_image, b"", b""))

    db_import_dir = repo_root / "data" / "codeql-imports" / "engine-client"

    _write_synthetic_codeql_db(db_import_dir, in_progress=True, finalized=False)
    with pytest.raises(FrameworkIntegrityError, match="inProgress: true"):
        _database_one(unit, scope, {})

    _write_synthetic_codeql_db(db_import_dir, in_progress=False, finalized=True)
    evil_link = db_import_dir / "db-cpp" / "escape.lnk"
    evil_link.symlink_to(target_root / "src" / "net.cpp")
    with pytest.raises(FrameworkIntegrityError, match="symlink"):
        _database_one(unit, scope, {})
    evil_link.unlink()

    _write_synthetic_codeql_db(
        db_import_dir,
        archived_entries=("D_/OtherRepo/unrelated.cpp",),
        source_location_prefix=r"D:\OtherRepo",
        finalized=True,
    )
    with pytest.raises(FrameworkIntegrityError, match="holds none of the scope's expected source files"):
        _database_one(unit, scope, {})

    _write_synthetic_codeql_db(
        db_import_dir,
        archived_entries=(
            "D_/Projects/SampleEngine/code/src/net.cpp",
            "D_/Projects/SampleEngine/code/include/net.h",
        ),
        source_location_prefix=WINDOWS_PREFIX,
        finalized=True,
    )
    db_record = _database_one(unit, scope, {})
    assert db_record["terminal_status"] == "SUCCEEDED"
    assert db_record["database_reused"] is False
    assert db_record["source_coverage"]["status"] == source_coverage.COMPLETE
    assert db_record["gaps"] == []
    published_db = unit.job.run_root / db_record["database_dir"]
    assert (published_db / "codeql-database.yml").is_file()
    assert (published_db / "src.zip").is_file()

    assert db_record["source_coverage"]["extraction"]["status"] == source_coverage.NOT_CHECKED

    reused_record = _database_one(unit, scope, {})
    assert reused_record["database_reused"] is True
    assert reused_record["database_identity"] == db_record["database_identity"]

    resolved_cfg = unit.job.run_root / "data" / "configuration" / "resolved.json"
    atomic_json(
        resolved_cfg,
        {"jobs": {"job_codeql_analysis": {"settings": {"external_databases": [asdict(ext_cfg)]}}}},
    )
    input_id_before = external_input_identity(target_root, unit.job.run_root, repo_root)
    (db_import_dir / "db-cpp" / "default" / "files.rel").write_bytes(b"\x09\x09\x09\x09")
    input_id_after = external_input_identity(target_root, unit.job.run_root, repo_root)
    assert input_id_before != input_id_after
    refreshed_record = _database_one(unit, scope, {})
    assert refreshed_record["database_reused"] is False
    assert refreshed_record["database_identity"] != db_record["database_identity"]

    sarif_file = unit.unit_root / "win-results.sarif"
    atomic_json(
        sarif_file,
        {
            "version": "2.1.0",
            "runs": [
                {
                    "originalUriBaseIds": {"%SRCROOT%": {"uri": WINDOWS_FILE_URI_BASE}},
                    "tool": {"driver": {"rules": [{"id": "cpp/tainted-packet"}]}},
                    "results": [
                        {
                            "ruleId": "cpp/tainted-packet",
                            "message": {"text": "Unchecked packet length"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "src/net.cpp", "uriBaseId": "%SRCROOT%"},
                                        "region": {"startLine": 1, "startColumn": 1},
                                    }
                                }
                            ],
                        }
                    ],
                }
            ],
        },
    )
    exec_ref = job_mod._artifact(
        unit.job.run_root,
        unit.unit_root / "scopes" / scope.scope_id / "executions" / "database" / "receipt.json",
    )
    owner = SharedArtifacts(unit.job.run_root, unit.job.attempt_root, {"run_id": "run-1", "job_id": "job_codeql_analysis", "attempt_id": "attempt_0001"})
    with publication_scope_for_owner(owner):
        normalized = _normalize_one(
            unit,
            {
                **refreshed_record,
                "query_profile": {"query_id": "default", "kind": "default"},
                "query_identity": "7" * 64,
                "sarif": job_mod._artifact(unit.job.run_root, sarif_file),
                "query_execution": exec_ref,
            },
        )
    assert normalized["observation_count"] == 1
    assert normalized["gaps"] == []

    whole_program_settings = replace(
        settings,
        export_queries=replace(settings.export_queries, mode="whole_program"),
    )
    unit.job.config.typed_settings = whole_program_settings
    cpp_export_profile = whole_program_settings.languages["cpp"].export_queries[0]

    class _FakeExportExecutor:
        def __init__(self, _image: Any, _run_root: Path, _settings: Any) -> None:
            pass

        def execute(
            self, action: str, _argv: Any, *, scratch_root: Path, database_source: Path | None = None
        ) -> Any:
            exec_out = scratch_root / "executions" / action
            exec_out.mkdir(parents=True, exist_ok=True)
            atomic_json(exec_out / "receipt.json", {"duration_ms": 5, "timed_out": False})
            if action == "export":
                assert database_source == published_db.resolve()
                exports_dir = scratch_root / "exports"
                exports_dir.mkdir(parents=True, exist_ok=True)
                from appsec_review.graph.contract import EXPORT_SCHEMA
                query_payload = {
                    "schema": EXPORT_SCHEMA,
                    "query_id": "call_sites",
                    "columns": ["caller_path"],
                    "rows": [["src/net.cpp"]],
                    "row_count": 1,
                    "truncated": False,
                    "bqrs_sha256": "8" * 64,
                }
                atomic_json(exports_dir / "call_sites.json", query_payload)
                atomic_json(
                    exports_dir / EXPORT_MANIFEST_NAME,
                    {
                        "schema": EXPORT_MANIFEST_SCHEMA,
                        "export_schema": EXPORT_SCHEMA,
                        "language": "cpp",
                        "pack": {
                            "query_pack": cpp_export_profile.query_pack,
                            "query_pack_version": cpp_export_profile.query_pack_version,
                            "tree_sha256": cpp_export_profile.tree_sha256,
                            "columns_sha256": cpp_export_profile.columns_sha256,
                        },
                        "row_limit": whole_program_settings.export_queries.row_limit,
                        "max_bytes": whole_program_settings.export_queries.max_bytes,
                        "scope": {"mode": "whole_program", "depth": 0, "seed_count": 0},
                        "exports": [
                            {
                                "query_id": "call_sites",
                                "path": "call_sites.json",
                                "sha256": file_sha256(exports_dir / "call_sites.json"),
                                "bytes": (exports_dir / "call_sites.json").stat().st_size,
                                "row_count": 1,
                                "exported_rows": 1,
                                "truncated": False,
                                "bqrs_sha256": "8" * 64,
                            }
                        ],
                    },
                )
            return SimpleNamespace(
                exit_code=0,
                timed_out=False,
                duration_ms=5,
                stdout_truncated=False,
                stderr_truncated=False,
                stdout_path=None,
            )

    exported = _export_one(unit, refreshed_record, executor_factory=_FakeExportExecutor)
    assert exported["export_status"] == "SUCCEEDED"
    assert exported["build_unit_id"] is None
    assert exported["gaps"] == []

    _write_synthetic_codeql_db(db_import_dir, in_progress=False, finalized=True)
    (db_import_dir / "db-cpp" / "default" / "files.rel").write_bytes(b"\x05\x06\x07\x08")
    extractor_logs = db_import_dir / "log" / "extractor"
    extractor_logs.mkdir(parents=True)
    for name in ("net.cpp", "probe.cpp"):
        (extractor_logs / f"{name}.log").write_text("\n".join((
            f"[E 00:37:46 125] Current directory: {WINDOWS_PREFIX}\\src",
            f"[E 00:37:46 125] Processed command line: extractor.exe {name}",
            f'[E 00:37:46 125] Warning[extractor-c++]: In construct_text_message: "{name}", line 2: '
            'catastrophic error: cannot open source file "gone.h"', "")), encoding="utf-8")
    stopped_record = _database_one(unit, scope, {})
    assert stopped_record["database_reused"] is False
    gap, = stopped_record["gaps"]
    assert "codeql_extraction_incomplete" in gap and gap.endswith("src/net.cpp")
    assert stopped_record["source_coverage"]["extraction"]["stopped_early_outside_scope"] == 1

    # The build that produced the database already reported this, so it is not reported twice.
    receipt = {"captured_codeql_database": {"id": "engine-client"}, "codeql_extraction": {"logs_read": 2}}
    reported_record = _database_one(unit, scope, {"build": receipt})
    assert reported_record["gaps"] == []


def test_windows_codeql_capture_script_contract_and_push_allowlist() -> None:
    script_path = REPO_ROOT / "scripts" / "windows-codeql-capture.ps1"
    raw_bytes = script_path.read_bytes()
    assert b"\r\n" not in raw_bytes
    text = raw_bytes.decode("utf-8")
    assert "Set-StrictMode -Version Latest" in text
    assert "$ErrorActionPreference = 'Stop'" in text
    for param_decl in (
        "[string]$SourceRoot",
        "[string]$BuildCommand",
        "[string]$OutputDatabaseDir",
        '[string]$Language = "cpp"',
        '[string]$DatabaseId = "windows-cpp"',
        '[string]$CodeQLExecutable = "codeql"',
        '[string]$ExpectedCodeQLVersion = "2.27.0"',
        "[switch]$AllowVersionMismatch",
        "[int]$Threads = 0",
        "[int]$RamMb = 0",
        '[string]$PushRepository = ""',
        '[string]$PushBranch = "main"',
        '[string]$PushTokenEnv = "APPSEC_XBOX_PUSH_TOKEN"',
    ):
        assert param_decl in text
    assert "^william-sollers_xbox/[A-Za-z0-9._-]+$" in text
    assert "appsec-review/external-codeql-database/1" in text
    assert "http.https://github.com/.extraheader=" in text


def test_external_database_settings_parse_min_compiled_files() -> None:
    from appsec_review.config.codeql import ExternalCodeQLDatabase
    import pytest

    db = ExternalCodeQLDatabase(id="client", language="cpp", path="data/codeql-imports/client", min_compiled_files=2000)
    assert db.min_compiled_files == 2000
    with pytest.raises(ValueError, match="min_compiled_files"):
        ExternalCodeQLDatabase(id="client", language="cpp", path="data/codeql-imports/client", min_compiled_files=-1)
    with pytest.raises(ValueError, match="min_compiled_files"):
        ExternalCodeQLDatabase(id="client", language="cpp", path="data/codeql-imports/client", min_compiled_files=True)  # type: ignore[arg-type]


def test_windows_ntfs_case_differences_and_outside_target_paths_preserved_without_error(tmp_path: Path) -> None:
    import zipfile
    from appsec_review.jobs.job_codeql_analysis.planning import CodeQLScope, SCOPE_SCHEMA
    from appsec_review.jobs.job_codeql_analysis.sarif import map_location, normalize_sarif, scope_first_party
    from appsec_review.jobs.job_codeql_analysis.source_coverage import (
        archived_files,
        database_record,
        expected_files,
    )
    from appsec_review.review.dispositions import SourceDispositions

    # Target has mixed-case POSIX paths; libs/ and build/ are NOT in target
    files = [
        {"path": "Engine/Net/Packet.cpp", "sha256": "a" * 64, "size_bytes": 100},
        {"path": "Game/Client/Session.cpp", "sha256": "b" * 64, "size_bytes": 100},
    ]

    # 1. SARIF %SRCROOT% with lowercase Windows path resolves 1.0 exact to Engine/Net/Packet.cpp
    bases = {"%SRCROOT%": {"uri": "file:///D:/Projects/SampleEngine/code/"}}
    hit = map_location(
        {"artifactLocation": {"uri": "engine/net/packet.cpp", "uriBaseId": "%SRCROOT%"}, "region": {"startLine": 12}},
        files=files,
        root=".",
        uri_bases=bases,
        source_prefixes=("D:\\Projects\\SampleEngine\\code",),
    )
    assert hit.path == "Engine/Net/Packet.cpp"
    assert hit.file_sha256 == "a" * 64
    assert hit.confidence == 1.0 and not hit.ambiguous

    # 2. Outside-target libs/ and build/ paths are kept, marked outside_target, and excluded from first-party leads
    sarif_doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "CodeQL", "rules": [{"id": "cpp/overflow"}]}},
                "originalUriBaseIds": bases,
                "results": [
                    {
                        "ruleId": "cpp/overflow",
                        "message": {"text": "in first-party"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "game/client/session.cpp", "uriBaseId": "%SRCROOT%"}, "region": {"startLine": 5}}}],
                    },
                    {
                        "ruleId": "cpp/overflow",
                        "message": {"text": "in excluded libs"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "libs/zlib/inflate.c", "uriBaseId": "%SRCROOT%"}, "region": {"startLine": 40}}}],
                    },
                    {
                        "ruleId": "cpp/overflow",
                        "message": {"text": "in excluded build dir"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "build/gen/proto.cpp", "uriBaseId": "%SRCROOT%"}, "region": {"startLine": 9}}}],
                    },
                ],
            }
        ],
    }
    records, gaps = normalize_sarif(
        sarif_doc,
        files=files,
        root=".",
        query_identity="q1",
        result_limit=100,
        source_prefixes=("D:\\Projects\\SampleEngine\\code",),
    )
    assert len(records) == 3
    assert records[0]["location"]["path"] == "Game/Client/Session.cpp"
    assert records[1]["location"]["path"] is None
    assert records[1]["location"]["producer_location"]["outside_target"] is True
    assert records[1]["location"]["producer_location"]["outside_target_path"] == "libs/zlib/inflate.c"

    dispositions = SourceDispositions(vendored=("libs/**",), generated=("build/**",))
    kept, excluded = scope_first_party(records, dispositions)
    assert len(kept) == 1 and kept[0]["location"]["path"] == "Game/Client/Session.cpp"
    assert excluded == {"generated": 1, "vendored": 1}

    # Even without explicit vendored/generated globs, outside_target paths bucket as "outside_target", never crashing
    kept2, excluded2 = scope_first_party(records, SourceDispositions())
    assert len(kept2) == 1
    assert excluded2 == {"outside_target": 2}

    # 3. src.zip with lowercase drive/folder + outside-target libs/ & build/ reconciles case-insensitively and reports PARTIAL
    db_dir = tmp_path / "db"
    db_dir.mkdir()
    (db_dir / "codeql-database.yml").write_text(
        "sourceLocationPrefix: D:\\Projects\\SampleEngine\\code\nprimaryLanguage: cpp\nfinalized: true\n",
        encoding="utf-8",
    )
    with zipfile.ZipFile(db_dir / "src.zip", "w") as zf:
        zf.writestr("d_/projects/sampleengine/code/engine/net/packet.cpp", "int x;\n")
        zf.writestr("d_/projects/sampleengine/code/libs/zlib/inflate.c", "int y;\n")
        zf.writestr("d_/projects/sampleengine/code/build/gen/proto.cpp", "int z;\n")

    arch = archived_files(db_dir)
    assert arch is not None and len(arch) == 3
    scope = CodeQLScope(
        SCOPE_SCHEMA, "codeql-unit-1", "cpp", ("C++",), "imported", ".", tuple(files),
        None, None, "external-codeql-db:client:data/codeql-imports/client", False,
        external_database_id="client", external_database_path="data/codeql-imports/client",
    )
    exp = expected_files(scope, None, lambda _id: {})
    rec = database_record(scope, exp, arch, lambda _p: True)
    assert rec["status"] == "partial"
    assert rec["scope_files_in_database"] == 1
    assert rec["outside_target_files_in_database"] == 2


def test_external_database_accepts_british_finalised_and_american_finalized_and_rejects_missing(tmp_path: Path) -> None:
    from appsec_review.jobs.job_codeql_analysis.job import _inspect_external_database

    repo = tmp_path / "repo"
    (repo / "data" / "codeql-imports").mkdir(parents=True)

    # 1. British `finalised: true` (real CodeQL 2.27.0 output) succeeds
    uk_db = _write_synthetic_codeql_db(repo / "data/codeql-imports/uk", finalized=True, finalized_key="finalised")
    resolved_uk, _ = _inspect_external_database(repo, "data/codeql-imports/uk", language="cpp")
    assert resolved_uk == uk_db.resolve()

    # 2. American `finalized: true` also succeeds
    us_db = _write_synthetic_codeql_db(repo / "data/codeql-imports/us", finalized=True, finalized_key="finalized")
    resolved_us, _ = _inspect_external_database(repo, "data/codeql-imports/us", language="cpp")
    assert resolved_us == us_db.resolve()

    # 3. Missing both `finalised` and `finalized` is rejected as an unfinished database
    _write_synthetic_codeql_db(repo / "data/codeql-imports/unfinished", finalized=None)
    with pytest.raises(FrameworkIntegrityError, match="not finalized"):
        _inspect_external_database(repo, "data/codeql-imports/unfinished", language="cpp")

    # 4. `finalised: false` is rejected
    _write_synthetic_codeql_db(repo / "data/codeql-imports/false-uk", finalized=False, finalized_key="finalised")
    with pytest.raises(FrameworkIntegrityError, match="not finalized"):
        _inspect_external_database(repo, "data/codeql-imports/false-uk", language="cpp")
