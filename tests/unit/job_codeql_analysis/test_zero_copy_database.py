"""Zero-copy CodeQL database clump tests: single /ro-database mount, scratch symlinks, and writable pools/strings."""

from __future__ import annotations

import errno
import importlib.util
import os
from pathlib import Path
import shutil
import stat
from types import SimpleNamespace

import pytest

import appsec_review.codeql.runtime as codeql_runtime_mod
from appsec_review.codeql.runtime import CodeQLExecutor, CodeQLImage
from appsec_review.jobs.artifacts import CODEQL_DATABASE
from appsec_review.jobs.job_codeql_analysis import build_job


class _RecordingRunner:
    def __init__(self, observe_paths: tuple[Path, ...] = ()) -> None:
        self.commands: list[tuple[str, ...]] = []
        self.observe_paths = observe_paths
        self.inflight_modes: dict[Path, int] = {}

    def __call__(self, argv, timeout_seconds: int) -> tuple[int, bytes, bytes, bool]:
        del timeout_seconds
        cmd = tuple(str(x) for x in argv)
        self.commands.append(cmd)
        if len(cmd) >= 2 and cmd[:2] == ("docker", "run") and "chown" not in cmd:
            for obs in self.observe_paths:
                if obs.exists() and not obs.is_symlink():
                    self.inflight_modes[obs] = stat.S_IMODE(obs.stat().st_mode)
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


def _populate_database_clump(db_dir: Path, *, seal_readonly: bool = True) -> dict[str, bytes]:
    db_cpp = db_dir / "db-cpp"
    default_dir = db_cpp / "default"
    relations = default_dir / "relations"
    trap = default_dir / "trap"
    pools = default_dir / "pools" / "0"
    strings = default_dir / "strings" / "0"
    for d in (relations, trap, pools, strings):
        d.mkdir(parents=True)

    yml = b"primaryLanguage: cpp\nfinalised: true\n"
    src_zip = b"PK\x03\x04" + (b"S" * 8192)
    rel_data = b"REL_PAYLOAD_" + (b"R" * 16384)
    top_rel_data = b"TOP_REL_" + (b"Q" * 8192)
    trap_data = b"TRAP_PAYLOAD_" + (b"T" * 4096)
    pool_meta = b"Dynamic-New-Entities\n"
    string_meta = b"STRING_POOL_HEADER\n"

    (db_dir / "codeql-database.yml").write_bytes(yml)
    (db_dir / "src.zip").write_bytes(src_zip)
    (db_cpp / "semmlecode.cpp.dbscheme").write_bytes(b"// dbscheme\n")
    (default_dir / "exprs.rel").write_bytes(top_rel_data)
    (relations / "calls.rel").write_bytes(rel_data)
    (trap / "part0.trap.gz").write_bytes(trap_data)
    (pools / "metadata").write_bytes(pool_meta)
    (strings / "strings.dat").write_bytes(string_meta)

    if seal_readonly:
        for root_s, dirs, files in os.walk(db_dir, topdown=False):
            rp = Path(root_s)
            for fname in files:
                os.chmod(rp / fname, 0o444)
            os.chmod(rp, 0o555)
    return {
        "src_zip": src_zip,
        "rel_data": rel_data,
        "top_rel_data": top_rel_data,
        "trap_data": trap_data,
        "pool_meta": pool_meta,
        "string_meta": string_meta,
    }


def _unseal_clump(db_dir: Path) -> None:
    if not db_dir.exists():
        return
    for root_s, _dirs, files in os.walk(db_dir, topdown=True):
        rp = Path(root_s)
        os.chmod(rp, 0o755)
        for fname in files:
            os.chmod(rp / fname, 0o644)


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
    payloads = _populate_database_clump(db_clump, seal_readonly=True)
    try:
        query_scratch = run_root / "jobs" / "job_codeql_analysis" / "scope_cpp" / "attempt_0001" / "scopes" / "query_run"
        obs_pool_dir = query_scratch / "query-database" / "db-cpp" / "default" / "pools"
        obs_pool_file = obs_pool_dir / "0" / "metadata"
        obs_str_file = query_scratch / "query-database" / "db-cpp" / "default" / "strings" / "0" / "strings.dat"
        runner = _RecordingRunner(observe_paths=(obs_pool_dir, obs_pool_file, obs_str_file))
        rt = CodeQLExecutor(
            settings=_fake_settings(),
            image=_fake_image(),
            run_root=run_root,
            runner=runner,
        )

        # 1. SARIF query execution against sealed 0444/0555 database_source clump
        q_exec = rt.execute(
            "query",
            ["--database", "query-database", "--output", "results.sarif"],
            scratch_root=query_scratch,
            database_source=db_clump,
        )
        assert q_exec.exit_code == 0
        assert q_exec.limits["database_storage"] == "readonly-clump-bind"

        # Heavy src.zip, .rel tables, relations, and trap in scratch are symlinks to /ro-database/..., NEVER copied!
        staged_db = query_scratch / "query-database"
        staged_src_zip = staged_db / "src.zip"
        assert staged_src_zip.is_symlink()
        assert os.readlink(staged_src_zip) == "/ro-database/src.zip"
        assert (db_clump / "src.zip").read_bytes() == payloads["src_zip"]

        default_dst = staged_db / "db-cpp" / "default"
        assert (default_dst / "exprs.rel").is_symlink()
        assert os.readlink(default_dst / "exprs.rel") == "/ro-database/db-cpp/default/exprs.rel"
        assert (default_dst / "relations").is_symlink()
        assert os.readlink(default_dst / "relations") == "/ro-database/db-cpp/default/relations"
        assert (default_dst / "trap").is_symlink()
        assert os.readlink(default_dst / "trap") == "/ro-database/db-cpp/default/trap"

        # In-flight container permissions are 0o777 / 0o666 (allowing non-root UID 10001 writes),
        # and post-run _close_write_window clears world-write to 0o775 / 0o664!
        assert runner.inflight_modes[obs_pool_dir] == 0o777
        assert runner.inflight_modes[obs_pool_file] == 0o666
        assert runner.inflight_modes[obs_str_file] == 0o666

        for wdir in (
            staged_db / "log",
            staged_db / "diagnostic",
            default_dst / "cache",
            default_dst / "pools",
            default_dst / "strings",
            default_dst / "results",
        ):
            assert wdir.is_dir() and not wdir.is_symlink()
            assert stat.S_IMODE(wdir.stat().st_mode) == 0o775

        staged_pool_file = default_dst / "pools" / "0" / "metadata"
        staged_string_file = default_dst / "strings" / "0" / "strings.dat"
        assert staged_pool_file.is_file() and not staged_pool_file.is_symlink()
        assert staged_pool_file.read_bytes() == payloads["pool_meta"]
        assert stat.S_IMODE(staged_pool_file.stat().st_mode) == 0o664
        assert staged_string_file.is_file() and not staged_string_file.is_symlink()
        assert staged_string_file.read_bytes() == payloads["string_meta"]
        assert stat.S_IMODE(staged_string_file.stat().st_mode) == 0o664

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

        # Inspect query + export docker run mounts: single /ro-database,readonly mount outside /scratch!
        docker_runs = [
            cmd
            for cmd in runner.commands
            if len(cmd) >= 2 and cmd[0] == "docker" and cmd[1] == "run" and "chown" not in cmd
        ]
        assert len(docker_runs) == 2
        for cmd in docker_runs:
            joined = " ".join(cmd)
            assert "dst=/ro-database,readonly" in joined
            assert not any("dst=/scratch/" in tok and tok.endswith(",readonly") for tok in cmd)

        # Reject database_source for unsupported actions (e.g., database creation itself).
        with pytest.raises(ValueError, match="only for query and export"):
            rt.execute(
                "database",
                ["--database", "new-db"],
                scratch_root=query_scratch,
                database_source=db_clump,
            )
    finally:
        _unseal_clump(db_clump)


def test_codeql_runner_make_host_accessible_ignores_erofs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner_file = Path(__file__).resolve().parents[3] / "containers" / "tools" / "codeql" / "codeql_runner.py"
    spec = importlib.util.spec_from_file_location("test_codeql_runner_erofs", runner_file)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    fake_scratch = tmp_path / "scratch"
    ro_file = fake_scratch / "readonly.dat"
    fake_scratch.mkdir()
    ro_file.write_bytes(b"abc")

    orig_Path = mod.Path
    orig_chmod = Path.chmod

    def _fake_path(arg: str | Path) -> Path:
        if str(arg) == "/scratch":
            return fake_scratch
        return orig_Path(arg)

    def _fake_chmod(self: Path, mode: int, *, follow_symlinks: bool = True) -> None:
        if self == ro_file:
            raise OSError(errno.EROFS, "Read-only file system", str(self))
        orig_chmod(self, mode, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(mod, "Path", _fake_path)
    monkeypatch.setattr(Path, "chmod", _fake_chmod)
    mod._make_host_accessible()
