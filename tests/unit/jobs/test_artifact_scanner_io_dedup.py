"""Unit regressions for scanner database staging, duplicate-binary scan deduplication, and executor polling."""

from __future__ import annotations

from copy import copy
import errno
import json
import os
from pathlib import Path
import shutil
import sqlite3
import struct
import time
from types import MappingProxyType, SimpleNamespace
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.config.assurance import ComponentReleases, ReviewPolicy
from appsec_review.container_runtime.catalog import ContainerCatalog, ToolImage
from appsec_review.container_runtime.executor import (
    FILE_SIZE_SIGNAL_EXIT,
    CommandOutcome,
    ContainerExecutor,
    ExecutionRequest,
    Mount,
    _ContainerOomMonitor,
    _OOM_POLL_INITIAL_SECONDS,
    _OOM_POLL_MAX_SECONDS,
)
from appsec_review.jobs.delivery_scope import scope_fields
from appsec_review.jobs.job_artifact_indexing import canonical_artifact_identity
from appsec_review.jobs.job_artifact_security_analysis import build_job
from appsec_review.jobs.job_artifact_security_analysis import job as security_job
from appsec_review.jobs.job_artifact_security_analysis import scanners as scanners_mod
from appsec_review.jobs.job_artifact_security_analysis.findings import scan_records
from appsec_review.jobs.job_artifact_security_analysis.scanners import (
    ContainerScannerRunner,
    _link_or_copy_readonly,
    _stage_cve_bin_tool_database,
)
from appsec_review.provenance import validate_observation_provenance
from appsec_review.retrieval import IndexBuilder, IndexIdentity, write_manifest
from appsec_review.retrieval.index import INDEX_SCHEMA
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.shared import SharedArtifacts, publication_scope_for_owner

ROOT = Path(__file__).resolve().parents[3]
DIGEST = "sha256:" + "1" * 64


def _minimal_elf64(marker: bytes = b"main") -> bytes:
    ph = struct.pack("<IIQQQQQQ", 0x6474E551, 0x7, 0, 0, 0, 0, 0, 0x10)
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        2,
        0x3E,
        1,
        0x400000,
        64,
        0,
        0,
        64,
        56,
        1,
        0,
        0,
        0,
    )
    return header + ph + b"\x00" + marker + b"\x00"


def _seed_cve_snapshot(snapshot_dir: Path) -> tuple[Path, Path]:
    snapshot_dir.mkdir(parents=True, exist_ok=True)
    source_cve = snapshot_dir / "cve.db"
    source_version_map = snapshot_dir / "version_map.db"
    with sqlite3.connect(source_cve) as conn:
        conn.execute("CREATE TABLE cve_severity (cve_number TEXT PRIMARY KEY, severity TEXT)")
    expired = time.time() - (60 * 86400)
    with sqlite3.connect(source_version_map) as conn:
        conn.execute("PRAGMA journal_mode = DELETE")
        conn.execute("CREATE TABLE sqlite (version TEXT, sourceId TEXT PRIMARY KEY)")
        conn.execute("INSERT INTO sqlite VALUES ('3.45.1', 'src-1')")
        conn.execute("CREATE TABLE latest_update_sqlite (datestamp DATETIME PRIMARY KEY)")
        conn.execute("INSERT INTO latest_update_sqlite VALUES (?)", (expired,))
    return source_cve, source_version_map


def _fixture_catalog(tmp_path: Path) -> ContainerCatalog:
    policy = MappingProxyType({
        "tmpfs": ["/tmp:rw,nosuid,nodev,noexec,size=128m"],
        "admission_timeout_seconds": 3600,
    })
    tool = ToolImage(
        "tool-fixture",
        "fixture",
        "1",
        "fixture:1",
        "/bin/fixture",
        "10001:10001",
        "none",
        "1g",
        "2",
        256,
        10,
        8,
        DIGEST,
        tmp_path / "tool.toml",
        MappingProxyType({}),
    )
    return ContainerCatalog(
        tmp_path / "catalog.toml",
        tmp_path / "policy.toml",
        policy,
        MappingProxyType({"tool-fixture": tool}),
    )


def _job_unit_context(
    run_root: Path,
    artifacts: list[dict[str, Any]],
    *,
    unit_id: str,
    source_fingerprint: str = "a" * 64,
) -> tuple[SimpleNamespace, dict[str, Any]]:
    config = load_config(ROOT / "appsec-review.toml")
    job_cfg = config.job("job_artifact_security_analysis")
    releases = {
        "platform": "1",
        "validation": "1",
        **{f"tool-{k}": "1" for k in ("blint", "syft", "grype", "osv-scanner", "spotbugs", "cve-bin-tool")},
    }
    attempt_root = run_root / "jobs/job_artifact_security_analysis/default/attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)
    shard = run_root / "data/indices/artifacts/upstream.sqlite"
    shard_sha = IndexBuilder(
        shard, name="artifacts", fingerprint="b" * 64, target_snapshot=source_fingerprint
    ).build()
    idx_identity = IndexIdentity(
        "artifacts",
        INDEX_SCHEMA,
        shard_sha,
        "b" * 64,
        shard.relative_to(run_root).as_posix(),
        {"job": "job_artifact_indexing"},
    )
    manifest_path = run_root / "data/indices/manifests/upstream.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=source_fingerprint,
        target_root=run_root,
        indexes=[idx_identity],
    )
    manifest_ref = {
        "path": manifest_path.relative_to(run_root).as_posix(),
        "sha256": file_sha256(manifest_path),
        "size_bytes": manifest_path.stat().st_size,
    }
    outputs: dict[str, Any] = {
        "load.accepted_artifacts": {
            "source_fingerprint": source_fingerprint,
            "language_build_handoff_sha256": "c" * 64,
            "artifact_index": manifest_ref,
            "artifacts": artifacts,
            "artifact_count": len(artifacts),
            "producer_gaps": [],
        },
        **{f"analyze.{cap}": {"observations": [], "gaps": []} for cap in security_job.CAPABILITIES},
    }
    ctx = SimpleNamespace(
        unit_id=unit_id,
        unit_root=attempt_root / unit_id.replace(".", "/"),
        job=SimpleNamespace(
            run_id=run_root.name,
            attempt_id="attempt_0001",
            run_root=run_root,
            attempt_root=attempt_root,
            repository_root=ROOT,
            target_root=run_root,
            source_fingerprint=source_fingerprint,
            orchestration={"system": "cli"},
            config=SimpleNamespace(job_id="job_artifact_security_analysis", settings=dict(job_cfg.settings)),
            tools=SimpleNamespace(disable_grype=False, enable_cve_bin_tool=True),
            review_policy=ReviewPolicy(releases=ComponentReleases(values=releases)),
            events=SimpleNamespace(write=lambda *_a, **_k: None),
            record_gap=lambda *_a, **_k: None,
        ),
        output=outputs.__getitem__,
    )
    return ctx, outputs


def test_cve_bin_tool_stages_version_map_once_across_five_scans(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_root = tmp_path / "run"
    run_root.mkdir()
    source_cve, source_version_map = _seed_cve_snapshot(tmp_path / "snapshot")
    orig_version_map_bytes = source_version_map.read_bytes()

    monkeypatch.setattr(scanners_mod.cve_bin_tool_feed, "consumer_settings", lambda _repo, _run: "settings")
    monkeypatch.setattr(
        scanners_mod.cve_bin_tool_feed,
        "verify_consumer",
        lambda _settings, *, tool_version: {
            "snapshot_id": "sha256-cbt",
            "manifest_sha256": "4" * 64,
            "directory": str(source_cve.parent),
            "nvd_snapshot_id": "sha256-nvd",
            "cve_count": 1,
        },
    )

    copyfile_calls: list[tuple[Path, Path]] = []
    real_copyfile = shutil.copyfile

    def counting_copyfile(src: str | os.PathLike[str], dst: str | os.PathLike[str], **kwargs: Any):
        copyfile_calls.append((Path(src), Path(dst)))
        return real_copyfile(src, dst, **kwargs)

    monkeypatch.setattr(scanners_mod.shutil, "copyfile", counting_copyfile)

    runner = ContainerScannerRunner(ROOT, run_root, run_root / "scratch")
    monkeypatch.setattr(runner.executor, "resolve_image", lambda _tool: DIGEST)

    executed_requests: list[ExecutionRequest] = []

    def fake_execute(self: ContainerExecutor, request: ExecutionRequest):
        self._validate(request, self.catalog.tool(request.tool_id))
        executed_requests.append(request)
        scratch = request.scratch_root
        (scratch / "stdout.bin").write_bytes(b"")
        (scratch / "stderr.bin").write_bytes(b"")
        atomic_json(scratch / "execution.json", {"exit_code": 0})
        (scratch / "output.json").write_bytes(b"[]")
        rel = scratch.relative_to(run_root).as_posix()
        return SimpleNamespace(
            stdout_path=f"{rel}/stdout.bin",
            stderr_path=f"{rel}/stderr.bin",
            receipt_path=f"{rel}/execution.json",
            stdout_truncated=False,
            stderr_truncated=False,
            exit_code=0,
            timed_out=False,
            file_size_limit_reached=False,
        )

    monkeypatch.setattr(ContainerExecutor, "execute", fake_execute)

    staged_mounts_seen: list[Path] = []
    strings_mounts_seen: list[Path] = []
    for idx in range(5):
        bin_path = run_root / "inputs" / f"bin_{idx}"
        bin_path.parent.mkdir(parents=True, exist_ok=True)
        bin_path.write_bytes(_minimal_elf64(f"fn_{idx}".encode("ascii")))
        artifact = {
            "canonical_identity": f"asr:artifact:bin-{idx}",
            "sha256": file_sha256(bin_path),
        }
        out = runner("cve_bin_tool", bin_path, artifact, 30, 4096)
        assert out["exit_code"] == 0 and out["payload"] == b"[]"
        cve_mount, version_map_mount, strings_mount = executed_requests[-1].extra_mounts
        assert (cve_mount.source, cve_mount.target, cve_mount.read_only) == (
            source_cve,
            "/database/cve.db",
            True,
        )
        assert (version_map_mount.target, version_map_mount.read_only) == (
            "/database/version_map.db",
            True,
        )
        assert version_map_mount.source.is_file()
        staged_mounts_seen.append(version_map_mount.source)
        assert (strings_mount.target, strings_mount.read_only) == ("/opt/tool/bin/strings", True)
        assert strings_mount.source.read_bytes() == scanners_mod._BINARY_STRINGS.read_bytes()
        strings_mounts_seen.append(strings_mount.source)

    assert len(executed_requests) == 5
    assert len(set(strings_mounts_seen)) == 1
    assert len(copyfile_calls) == 1
    assert len(set(staged_mounts_seen)) == 1
    assert source_version_map.read_bytes() == orig_version_map_bytes

    # If the staged file is removed, runner re-stages cleanly on next scan.
    staged_mounts_seen[0].chmod(0o600)
    staged_mounts_seen[0].unlink()
    extra_bin = run_root / "inputs" / "bin_restage"
    extra_bin.write_bytes(_minimal_elf64(b"restage"))
    runner(
        "cve_bin_tool",
        extra_bin,
        {"canonical_identity": "asr:artifact:bin-restage", "sha256": file_sha256(extra_bin)},
        30,
        4096,
    )
    assert len(copyfile_calls) == 2

    # Standalone _stage_cve_bin_tool_database signature remains intact.
    direct_mounts = _stage_cve_bin_tool_database(
        source_cve.parent,
        run_root / "direct-scratch",
        "tok",
        "inv1",
        runtime_user="10001:10001",
    )
    assert len(direct_mounts) == 2 and all(m.read_only for m in direct_mounts)


def test_link_or_copy_readonly_uses_hardlink_and_falls_back_to_copyfile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "src.bin"
    src.write_bytes(b"immutable-payload")
    dst_linked = tmp_path / "linked" / "dst.bin"

    _link_or_copy_readonly(src, dst_linked)
    assert dst_linked.read_bytes() == b"immutable-payload"
    assert src.stat().st_ino == dst_linked.stat().st_ino

    monkeypatch.setattr(
        scanners_mod.os,
        "link",
        lambda *_a, **_k: (_ for _ in ()).throw(OSError(errno.EXDEV, "cross-device link")),
    )
    dst_copied = tmp_path / "copied" / "dst.bin"
    _link_or_copy_readonly(src, dst_copied)
    assert dst_copied.read_bytes() == b"immutable-payload"
    assert src.stat().st_ino != dst_copied.stat().st_ino


@pytest.mark.parametrize("capability", ("blint", "cve_bin_tool"), ids=["blint", "cve_bin_tool"])
def test_identical_binaries_execute_container_once_with_valid_provenance_for_all_three_identities(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capability: str
) -> None:
    run_root = tmp_path / "run"
    run_root.mkdir()
    fp = "a" * 64

    if capability == "cve_bin_tool":
        source_cve, _ = _seed_cve_snapshot(tmp_path / "snapshot")
        monkeypatch.setattr(scanners_mod.cve_bin_tool_feed, "consumer_settings", lambda _repo, _run: "settings")
        monkeypatch.setattr(
            scanners_mod.cve_bin_tool_feed,
            "verify_consumer",
            lambda _settings, *, tool_version: {
                "snapshot_id": "sha256-cbt",
                "manifest_sha256": "5" * 64,
                "directory": str(source_cve.parent),
                "nvd_snapshot_id": "sha256-nvd",
                "cve_count": 2,
            },
        )

    elf_bytes = _minimal_elf64(b"identical-server-binary")
    locations = (
        ("u-build", "build/server"),
        ("u-install", "install/bin/server"),
        ("u-package", "stage/usr/bin/server"),
    )
    artifacts: list[dict[str, Any]] = []
    for idx, (build_unit_id, rel_workspace) in enumerate(locations):
        rel_path = f"jobs/job_language_build/{build_unit_id}/attempt_0001/out/build_workspaces/{rel_workspace}"
        disk_path = run_root / rel_path
        disk_path.parent.mkdir(parents=True, exist_ok=True)
        disk_path.write_bytes(elf_bytes)
        raw_row = {
            "path": rel_path,
            "workspace_path": rel_workspace,
            "sha256": file_sha256(disk_path),
            "size_bytes": len(elf_bytes),
            "kind": "executable",
            "scope_role": 'deliverable',
            "build_unit_id": build_unit_id,
            "producer": {"build_unit_id": build_unit_id, "family": "native"},
            "artifact_id": f"artifact-server-{idx:02d}",
        }
        canonical = canonical_artifact_identity(fp, build_unit_id, raw_row).value
        artifacts.append({**raw_row, **scope_fields(raw_row), "canonical_identity": canonical})

    # Distinct basename with same bytes must still launch its own scan because argv/reports depend on name.
    other_rel = "jobs/job_language_build/u-client/attempt_0001/out/build_workspaces/build/client"
    other_disk = run_root / other_rel
    other_disk.parent.mkdir(parents=True, exist_ok=True)
    other_disk.write_bytes(elf_bytes)
    other_raw = {
        "path": other_rel,
        "workspace_path": "build/client",
        "sha256": file_sha256(other_disk),
        "size_bytes": len(elf_bytes),
        "kind": "executable",
        "scope_role": 'deliverable',
        "build_unit_id": "u-client",
        "producer": {"build_unit_id": "u-client", "family": "native"},
        "artifact_id": "artifact-client-00",
    }
    other_artifact = {
        **other_raw,
        **scope_fields(other_raw),
        "canonical_identity": canonical_artifact_identity(fp, "u-client", other_raw).value,
    }

    monkeypatch.setattr(ContainerExecutor, "resolve_image", lambda *_a, **_k: DIGEST)
    executed_requests: list[ExecutionRequest] = []

    def fake_execute(self: ContainerExecutor, request: ExecutionRequest):
        executed_requests.append(request)
        scratch = request.scratch_root
        (scratch / "stdout.bin").write_bytes(b"")
        (scratch / "stderr.bin").write_bytes(b"")
        atomic_json(scratch / "execution.json", {"exit_code": 0, "invocation": len(executed_requests)})
        target_name = Path(request.argv[-1] if capability == "cve_bin_tool" else request.argv[request.argv.index("--src") + 1]).name
        if capability == "blint":
            atomic_json(scratch / f"{target_name}-metadata.json", {"file_path": f"/target/{target_name}", "has_nx": False})
            atomic_json(
                scratch / "findings.json",
                {"findings": [{"id": "CHECK_NX", "severity": "HIGH", "filename": f"/target/{target_name}"}]},
            )
            exit_code = 0
        else:
            (scratch / "output.json").write_bytes(
                json.dumps(
                    [
                        {
                            "vendor": "zlib",
                            "product": "zlib",
                            "version": "1.2.11",
                            "cve_number": "CVE-2018-25032",
                            "severity": "HIGH",
                            "paths": f"/target/{target_name}",
                        }
                    ]
                ).encode("utf-8")
            )
            exit_code = 1
        rel = scratch.relative_to(run_root).as_posix()
        return SimpleNamespace(
            stdout_path=f"{rel}/stdout.bin",
            stderr_path=f"{rel}/stderr.bin",
            receipt_path=f"{rel}/execution.json",
            stdout_truncated=False,
            stderr_truncated=False,
            exit_code=exit_code,
            timed_out=False,
            file_size_limit_reached=False,
        )

    monkeypatch.setattr(ContainerExecutor, "execute", fake_execute)

    ctx, outputs = _job_unit_context(run_root, artifacts, unit_id=f"analyze.{capability}", source_fingerprint=fp)
    units = {unit.unit_id: unit.handler for unit in build_job().units}

    with publication_scope_for_owner(SharedArtifacts.for_job(ctx.job)):
        analyze_out = units[f"analyze.{capability}"](ctx)
        outputs[f"analyze.{capability}"] = analyze_out
        index_out = units["index.observations"](ctx)
        outputs["index.observations"] = index_out
        publish_out = units["acceptance.publish_handoff"](ctx)

    # All 3 identical-(sha256, presented_name) artifacts ran only ONE container execution!
    assert len(executed_requests) == 1
    assert analyze_out["observation_count"] == 3
    observations = analyze_out["observations"]
    assert {obs["artifact"]["canonical_identity"] for obs in observations} == {
        art["canonical_identity"] for art in artifacts
    }
    assert len({obs["fingerprint"] for obs in observations}) == 3
    assert len({obs["execution_receipt"]["path"] for obs in observations}) == 3
    assert len({obs["result_artifact"]["path"] for obs in observations}) == 3

    with publication_scope_for_owner(SharedArtifacts.for_job(ctx.job)):
        for obs in observations:
            assert obs["gaps"] == []
            assert (run_root / obs["execution_receipt"]["path"]).is_file()
            summary, findings = scan_records(obs)
            assert len(findings) == 1
            validate_observation_provenance(
                run_root,
                [rec.payload for rec in (summary, *findings)],
                parser_identity=security_job.PARSER_IDENTITY,
            )

    assert index_out["observation_count"] == 3
    assert index_out["finding_count"] == 3
    assert publish_out["terminal_status"] == "SUCCEEDED"

    # Scanning a 4th artifact with the same sha256 but different basename ("client") executes a 2nd container.
    ctx_mixed, _ = _job_unit_context(
        run_root, [*artifacts, other_artifact], unit_id=f"analyze.{capability}", source_fingerprint=fp
    )
    executed_requests.clear()
    with publication_scope_for_owner(SharedArtifacts.for_job(ctx_mixed.job)):
        mixed_out = units[f"analyze.{capability}"](ctx_mixed)
    assert mixed_out["observation_count"] == 4
    assert len(executed_requests) == 2


def test_job_validation_scope_hashes_large_dwarf_binary_once_across_analyzers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_root = tmp_path / "run"
    run_root.mkdir()
    fp = "a" * 64
    dwarf_elf = _minimal_elf64(b"dwarf-sections-" + b"D" * 8192)
    rel_path = "jobs/job_language_build/u1/attempt_0001/out/build_workspaces/build/unstripped_daemon"
    disk_path = run_root / rel_path
    disk_path.parent.mkdir(parents=True, exist_ok=True)
    disk_path.write_bytes(dwarf_elf)
    raw_row = {
        "path": rel_path,
        "workspace_path": "build/unstripped_daemon",
        "sha256": file_sha256(disk_path),
        "size_bytes": len(dwarf_elf),
        "kind": "executable",
        "scope_role": 'deliverable',
        "build_unit_id": "u1",
        "producer": {"build_unit_id": "u1", "family": "native"},
        "artifact_id": "artifact-dwarf-01",
    }
    artifact = {
        **raw_row,
        **scope_fields(raw_row),
        "canonical_identity": canonical_artifact_identity(fp, "u1", raw_row).value,
    }

    import appsec_review.storage.validation as val_mod

    real_sha256 = val_mod.file_sha256
    binary_hash_calls = 0

    def counting_sha256(target: Path) -> str:
        nonlocal binary_hash_calls
        if target.resolve() == disk_path.resolve():
            binary_hash_calls += 1
        return real_sha256(target)

    monkeypatch.setattr(val_mod, "file_sha256", counting_sha256)
    monkeypatch.setattr(security_job, "file_sha256", counting_sha256)

    ctx, outputs = _job_unit_context(run_root, [artifact], unit_id="analyze.inventory", source_fingerprint=fp)
    units = {unit.unit_id: unit.handler for unit in build_job().units}
    with security_job._execution_memo_scope(run_root):
        with publication_scope_for_owner(SharedArtifacts.for_job(ctx.job)):
            for cap in ("inventory", "native", "jvm", "packages", "wasm", "spotbugs", "osv"):
                outputs[f"analyze.{cap}"] = units[f"analyze.{cap}"](ctx)
    assert binary_hash_calls == 1


def test_container_executor_adaptive_oom_backoff_host_mount_cache_and_limits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Adaptive OOM monitor backoff: starts at 0.02s and doubles up to 0.20s cap.
    waits: list[float] = []
    monitor = _ContainerOomMonitor(
        "appsec-backoff-test",
        cgroup_root=tmp_path / "no-cgroup",
        docker_socket=tmp_path / "no-docker.sock",
    )
    assert monitor.poll_interval == _OOM_POLL_INITIAL_SECONDS == 0.02
    assert monitor.max_poll_interval == _OOM_POLL_MAX_SECONDS == 0.20

    def fake_wait(delay: float) -> bool:
        waits.append(round(delay, 4))
        if len(waits) >= 6:
            monitor._stop.set()
            return True
        return False

    monkeypatch.setattr(monitor._stop, "wait", fake_wait)
    monitor._loop()
    assert waits == [0.02, 0.04, 0.08, 0.16, 0.2, 0.2]

    # 2. Timeout, exit-code, OOM, and output-limit / file-size-limit preservation.
    target = tmp_path / "target"
    target.mkdir()
    run_root = tmp_path / "run"
    cat = _fixture_catalog(tmp_path)

    # 2a. Exit code + stdout/stderr truncation
    exec_trunc = ContainerExecutor(
        cat,
        run_root,
        runner=lambda argv, _t: (
            CommandOutcome(0, (DIGEST + "\n").encode(), b"")
            if tuple(argv[:3]) == ("docker", "image", "inspect")
            else CommandOutcome(3, b"0123456789abcdef", b"9876543210")
        ),
    )
    res_trunc = exec_trunc.execute(
        ExecutionRequest("tool-fixture", ("/bin/fixture",), target, run_root / "scratch-trunc")
    )
    assert res_trunc.exit_code == 3
    assert res_trunc.stdout_truncated is True and res_trunc.stderr_truncated is True
    assert res_trunc.terminal_status == "COMPLETED"
    assert (run_root / res_trunc.stdout_path).read_bytes() == b"01234567"

    # 2b. Timeout kills container and records TIMEOUT
    killed: list[tuple[str, ...]] = []

    def timeout_runner(argv, _t):
        argv = tuple(argv)
        if argv[:3] == ("docker", "image", "inspect"):
            return CommandOutcome(0, DIGEST.encode(), b"")
        if argv[:2] == ("docker", "kill"):
            killed.append(argv)
            return CommandOutcome(0, b"", b"")
        return CommandOutcome(None, b"part", b"slow", timed_out=True)

    res_timeout = ContainerExecutor(cat, run_root, runner=timeout_runner).execute(
        ExecutionRequest("tool-fixture", ("/bin/fixture",), target, run_root / "scratch-timeout")
    )
    assert res_timeout.timed_out is True and res_timeout.terminal_status == "TIMEOUT"
    assert len(killed) == 1

    # 2c. Direct cgroup OOM kill detection without scanning unrelated cgroup slices
    cg_root = tmp_path / "cgroup"
    cg_root.mkdir()

    def oom_runner(argv, _t):
        argv = list(argv)
        if argv[:3] == ["docker", "image", "inspect"]:
            return CommandOutcome(0, DIGEST.encode(), b"")
        cname = argv[argv.index("--name") + 1]
        scope_dir = cg_root / "system.slice" / f"docker-{cname}.scope"
        scope_dir.mkdir(parents=True, exist_ok=True)
        (scope_dir / "memory.events").write_text("oom 1\noom_kill 1\n", encoding="utf-8")
        return CommandOutcome(1, b"", b"killed", oom_killed=False)

    res_oom = ContainerExecutor(
        cat, run_root, runner=oom_runner, cgroup_root=cg_root, docker_socket=tmp_path / "absent.sock"
    ).execute(ExecutionRequest("tool-fixture", ("/bin/fixture",), target, run_root / "scratch-oom"))
    assert res_oom.oom_killed is True and res_oom.terminal_status == "OOM"

    # 2d. RLIMIT_FSIZE signal exit maps to FILE_SIZE_LIMIT
    res_fsize = ContainerExecutor(
        cat,
        run_root,
        runner=lambda argv, _t: (
            CommandOutcome(0, DIGEST.encode(), b"")
            if tuple(argv[:3]) == ("docker", "image", "inspect")
            else CommandOutcome(FILE_SIZE_SIGNAL_EXIT, b"", b"")
        ),
    ).execute(
        ExecutionRequest(
            "tool-fixture",
            ("/bin/fixture",),
            target,
            run_root / "scratch-fsize",
            file_size_limit_bytes=64,
        )
    )
    assert res_fsize.file_size_limit_reached is True and res_fsize.terminal_status == "FILE_SIZE_LIMIT"

    # 3. Host mount inspection inside code-location container caches across mounts and shallow executor copies.
    monkeypatch.setenv("HOSTNAME", "dagster-code-loc")
    orig_exists = Path.exists
    monkeypatch.setattr(
        Path,
        "exists",
        lambda self: True if str(self) == "/.dockerenv" else orig_exists(self),
    )
    host_inspect_calls = 0

    def mount_runner(argv, _t):
        nonlocal host_inspect_calls
        argv = tuple(argv)
        if argv[:3] == ("docker", "image", "inspect"):
            return CommandOutcome(0, DIGEST.encode(), b"")
        if argv[:3] == ("docker", "inspect", "dagster-code-loc"):
            host_inspect_calls += 1
            return CommandOutcome(
                0,
                json.dumps([{"Destination": str(tmp_path), "Source": "/host/work"}]).encode("utf-8"),
                b"",
            )
        return CommandOutcome(0, b"", b"")

    base_exec = ContainerExecutor(cat, run_root, runner=mount_runner)
    extra_db = tmp_path / "db"
    extra_db.mkdir()
    for idx in range(3):
        cloned = copy(base_exec)
        cloned.execute(
            ExecutionRequest(
                "tool-fixture",
                ("/bin/fixture",),
                target,
                run_root / f"scratch-mount-{idx}",
                extra_mounts=(Mount(extra_db, "/database", True),),
            )
        )
    assert host_inspect_calls == 1
