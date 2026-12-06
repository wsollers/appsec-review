"""Zero-copy CodeQL database clump tests: read-only mounts without shutil.copytree or tree_manifest."""

from __future__ import annotations

from pathlib import Path
import shutil
from types import SimpleNamespace

import pytest

import appsec_review.codeql.runtime as codeql_runtime_mod
from appsec_review.codeql.runtime import CodeQLExecutor, CodeQLImage
from appsec_review.jobs.artifacts import CODEQL_DATABASE
from appsec_review.jobs.job_codeql_analysis import build_job


class _RecordingRunner:
    def __init__(self) -> None:
        self.commands: list[tuple[str, ...]] = []

    def __call__(self, argv, timeout_seconds: int) -> tuple[int, bytes, bytes, bool]:
        del timeout_seconds
        cmd = tuple(str(x) for x in argv)
        self.commands.append(cmd)
        if len(cmd) >= 3 and cmd[:3] == ("docker", "volume", "inspect"):
            return (0, b"2026-12-05T00:00:00Z\n", b"", False)
        if len(cmd) >= 4 and cmd[:3] == ("docker", "image", "inspect"):
            return (0, (cmd[3] + "\n").encode("utf-8"), b"", False)
        return (0, b"", b"", False)


def _fake_settings() -> SimpleNamespace:
    return SimpleNamespace(
        source_image_tag="codeql:test",
        source_image_id="sha256:" + "a" * 64,
        database_timeout_seconds=60,
        query_timeout_seconds=60,
        inventory_timeout_seconds=30,
        export_timeout_seconds=60,
        compile_timeout_seconds=60,
        output_bytes=65536,
        threads=2,
        ram_mb=2048,
        compile_threads=2,
        compile_ram_mb=2048,
        preinstalled_runtimes=(),
    )


def _fake_image() -> CodeQLImage:
    digest = "sha256:" + "b" * 64
    return CodeQLImage(
        schema="appsec-review/codeql-derived-image/3",
        identity="img-ident-1",
        source_image_id=digest,
        build_image_id=digest,
        build_image_tag="codeql:test",
        image_id=digest,
        image_tag="codeql:test",
        runtime_user="1000:1000",
        component_release_id="codeql-2.20.0",
        runner_release_id="runner-1",
        reused=True,
        manifest_path="jobs/job_codeql_analysis/default/current/image.json",
        preinstalled=False,
        runner_source="image",
    )


def _populate_database_clump(db_dir: Path) -> dict[str, bytes]:
    db_cpp = db_dir / "db-cpp"
    relations = db_cpp / "default" / "relations"
    trap = db_cpp / "default" / "trap"
    relations.mkdir(parents=True)
    trap.mkdir(parents=True)

    yml = b"primaryLanguage: cpp\nfinalised: true\n"
    src_zip = b"PK\x03\x04" + (b"S" * 8192)
    rel_data = b"REL_PAYLOAD_" + (b"R" * 16384)
    trap_data = b"TRAP_PAYLOAD_" + (b"T" * 4096)

    (db_dir / "codeql-database.yml").write_bytes(yml)
    (db_dir / "src.zip").write_bytes(src_zip)
    (db_cpp / "semmlecode.cpp.dbscheme").write_bytes(b"// dbscheme\n")
    (relations / "calls.rel").write_bytes(rel_data)
    (trap / "part0.trap.gz").write_bytes(trap_data)
    return {"src_zip": src_zip, "rel_data": rel_data, "trap_data": trap_data}


def test_codeql_database_artifact_is_zero_copy_dir_clump_and_tree_manifest_is_retired() -> None:
    job = build_job()
    assert CODEQL_DATABASE in job.produces
    assert CODEQL_DATABASE.kind == "dir"
    assert CODEQL_DATABASE.pattern == "."
    assert not hasattr(codeql_runtime_mod, "tree_manifest")


def test_query_and_export_mount_database_clump_readonly_without_copytree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("APPSEC_NATIVE_EXECUTION", raising=False)

    def _forbid_copytree(*_args, **_kwargs):
        raise AssertionError("shutil.copytree must never be called for CodeQL query/export database clumps")

    monkeypatch.setattr(shutil, "copytree", _forbid_copytree)

    run_root = tmp_path / "runs" / "2026-12-05-0001"
    db_clump = (
        run_root
        / "jobs"
        / "job_codeql_analysis"
        / "scope_cpp"
        / "attempt_0001"
        / "out"
        / "codeql_database"
        / "database"
    )
    payloads = _populate_database_clump(db_clump)

    runner = _RecordingRunner()
    rt = CodeQLExecutor(
        settings=_fake_settings(),
        image=_fake_image(),
        run_root=run_root,
        runner=runner,
    )

    # 1. SARIF query execution against immutable database_source clump
    query_scratch = run_root / "jobs" / "job_codeql_analysis" / "scope_cpp" / "attempt_0001" / "scopes" / "query_run"
    q_exec = rt.execute(
        "query",
        ["--database", "query-database", "--output", "results.sarif"],
        scratch_root=query_scratch,
        database_source=db_clump,
    )
    assert q_exec.exit_code == 0
    assert q_exec.limits["database_storage"] == "readonly-clump-bind"

    # Heavy src.zip and relations/trap directories in scratch are zero-byte mountpoints, NEVER copied!
    staged_src_zip = query_scratch / "query-database" / "src.zip"
    assert staged_src_zip.is_file() and staged_src_zip.stat().st_size == 0
    assert (db_clump / "src.zip").read_bytes() == payloads["src_zip"]
    assert not (query_scratch / "query-database" / "db-cpp" / "default" / "relations" / "calls.rel").exists()
    assert (query_scratch / "query-database" / "db-cpp" / "default" / "cache").is_dir()

    # 2. Graph export execution against the same immutable database_source clump
    export_scratch = run_root / "jobs" / "job_codeql_analysis" / "scope_cpp" / "attempt_0001" / "scopes" / "export_run"
    (export_scratch / "export").mkdir(parents=True, exist_ok=True)
    e_exec = rt.execute(
        "export",
        ["--database", "export/database", "--output-dir", "exports"],
        scratch_root=export_scratch,
        database_source=db_clump,
    )
    assert e_exec.exit_code == 0
    assert e_exec.limits["database_storage"] == "readonly-clump-bind"

    # Inspect query + export docker run mounts (excluding volume chown helper): readonly bind mounts for src.zip, relations, and trap!
    docker_runs = [
        cmd
        for cmd in runner.commands
        if len(cmd) >= 2 and cmd[0] == "docker" and cmd[1] == "run" and "chown" not in cmd
    ]
    assert len(docker_runs) == 2
    for cmd, prefix in zip(docker_runs, ("/scratch/query-database", "/scratch/export/database"), strict=True):
        joined = " ".join(cmd)
        assert f"dst={prefix}/src.zip,readonly" in joined
        assert f"dst={prefix}/db-cpp/default/relations,readonly" in joined
        assert f"dst={prefix}/db-cpp/default/trap,readonly" in joined

    # Reject database_source for unsupported actions (e.g., database creation itself).
    with pytest.raises(ValueError, match="only for query and export"):
        rt.execute(
            "database",
            ["--database", "new-db"],
            scratch_root=query_scratch,
            database_source=db_clump,
        )
