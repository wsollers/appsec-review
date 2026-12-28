"""Run the CodeQL analysis actions in the pinned Windows CodeQL container.

The image holds the same ``codeql_runner.py`` as the Linux image. A Windows container cannot mount
the application's Linux paths, so inputs and outputs travel as tar streams over the Docker API.
"""
from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import asdict
import hashlib
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tarfile
import threading
import time
from typing import Any
from uuid import uuid4

from appsec_review.application_paths import application_asset
from appsec_review.codeql import query_runner, source_only_runner
from appsec_review.container_runtime.windows_codeql_build import (
    _SHA_HEX_RE, _wait_for_container_exit, _WindowsDockerClient,
)
from appsec_review.runtime import execution_safety as safety, resources
from appsec_review.storage import canonical_json, platform_file_sha256

GUEST_SCRATCH = "C:\\scratch"
GUEST_PYTHON = r"C:\python\python.exe"
GUEST_RUNNER = r"C:\appsec\codeql_runner.py"
GUEST_BATCH_RUNNER = r"C:\scratch\export\_batch_export_runner.py"
GUEST_COMPILE_CACHE = r"C:\codeql-cache"
_BATCH_RUNNER = "export/_batch_export_runner.py"
CONTAINER_PREFIX = "appsec-review-codeql-"
CONTAINER_LABEL = "org.appsec-review.codeql-action"
_TRANSFER_SECONDS = 3600
_PROGRESS_SECONDS = 60
_LOG_SECONDS = 600
_RELATIVE = re.compile(r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*")
_CACHED_ACTIONS = frozenset({"query", "export", "compile"})
_slots, _running = threading.Condition(), 0


def windows_image(settings: Any, *, releases: Mapping[str, str], repository_root: Path):
    """The declared image. The runner is the application's own file, so target evidence hashing refuses it."""
    from .runtime import RUNNER_ASSET, CodeQLImage
    candidate = repository_root / RUNNER_ASSET
    runner_sha256 = platform_file_sha256(candidate if candidate.is_file() else application_asset(RUNNER_ASSET))
    windows = settings.windows_analysis
    codeql, runner = releases.get("codeql") or None, releases.get("codeql_runner") or None
    schema = "appsec-review/codeql-windows-image/1"
    identity = hashlib.sha256(canonical_json({
        "schema": schema, "image_id": windows.docker_image_id, "codeql": codeql,
        "codeql_runner": runner, "runner_sha256": runner_sha256,
        "runtime_user": settings.runtime_user})).hexdigest()
    return CodeQLImage(
        schema, identity, windows.docker_image_id, windows.docker_image_id, windows.docker_image,
        windows.docker_image_id, windows.docker_image, settings.runtime_user, codeql, runner, True, "",
        platform="windows")


@contextmanager
def _slot(limit: int) -> Iterator[None]:
    global _running
    with _slots:
        while _running >= limit:
            safety.check_running()
            _slots.wait(1.0)
        _running += 1
    try:
        yield
    finally:
        with _slots:
            _running -= 1
            _slots.notify_all()


def _argument(argv: Sequence[str], name: str) -> str:
    try:
        value = argv[argv.index(name) + 1]
    except (ValueError, IndexError) as exc:
        raise ValueError(f"CodeQL {name} is required") from exc
    if not _RELATIVE.fullmatch(value) or any(part in {".", ".."} for part in value.split("/")):
        raise ValueError(f"CodeQL {name} path is invalid")
    return value


def _add_tree(archive: tarfile.TarFile, source: Path, name: str) -> None:
    paths = [source, *sorted(source.rglob("*"))] if source.is_dir() else [source]
    for path in paths:
        info = path.lstat()
        member = tarfile.TarInfo((PurePosixPath(name) / path.relative_to(source).as_posix()).as_posix())
        member.mtime = int(info.st_mtime)
        if stat.S_ISDIR(info.st_mode):
            member.type, member.mode = tarfile.DIRTYPE, 0o755
            archive.addfile(member)
        elif stat.S_ISREG(info.st_mode):
            member.size, member.mode = info.st_size, 0o644
            with path.open("rb") as stream:
                archive.addfile(member, stream)
        else:
            raise ValueError(f"CodeQL input is not a regular file: {member.name}")


def _send(client: _WindowsDockerClient, container_id: str, inputs: Sequence[tuple[Path, str]]) -> None:
    if not inputs:
        return
    remaining = client._remaining()
    process = subprocess.Popen([*client.prefix, "cp", "-", f"{container_id}:{GUEST_SCRATCH}"],
                               stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    assert process.stdin is not None and process.stderr is not None
    watchdog = threading.Timer(remaining, process.kill)
    watchdog.daemon = True
    watchdog.start()
    broken = False
    try:
        try:
            with tarfile.open(fileobj=process.stdin, mode="w|", bufsize=1024 * 1024) as archive:
                for source, name in inputs:
                    _add_tree(archive, source, name)
            process.stdin.close()
        except BrokenPipeError:
            broken = True
        error = process.stderr.read(65536).decode("utf-8", "replace").strip()
        code = process.wait(timeout=60)
        if broken or code != 0:
            raise RuntimeError(f"CodeQL input transfer to the Windows container failed: {error}")
    finally:
        watchdog.cancel()
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        for stream in (process.stdin, process.stderr):
            try:
                stream.close()
            except OSError:
                pass


def _guest(name: str) -> str:
    return GUEST_SCRATCH + "\\" + name.replace("/", "\\")


def _inputs(action: str, argv: Sequence[str], scratch: Path, database_source: Path | None,
            run_root: Path) -> list[tuple[Path, str]]:
    """Host paths and their names under ``C:\\scratch``, in transfer order."""
    result: list[tuple[Path, str]] = []
    if action == "inventory":
        name = _argument(argv, "--asset-lock")
        result.append((scratch / name, name))
    elif action == "database":
        if "--replay" in argv or argv[argv.index("--mode") + 1] != "none":
            raise ValueError("Windows CodeQL analysis does not replay Linux build commands")
        name = _argument(argv, "--workspace")
        result.append((scratch / name, name))
        if source_only_runner.is_staged(scratch):
            result.append((scratch / source_only_runner.STAGED_DIRECTORY, source_only_runner.STAGED_DIRECTORY))
    elif action in {"compile", "export"}:
        result.append((scratch / "export", "export"))
    elif action == "query" and query_runner.is_staged(scratch):
        result.append((scratch / query_runner.STAGED_DIRECTORY, query_runner.STAGED_DIRECTORY))
    if action in {"query", "export"}:
        if database_source is None:
            raise ValueError("Windows CodeQL analysis requires a database source")
        resolved = database_source.resolve(strict=True)
        if database_source.is_symlink() or not resolved.is_dir() or run_root not in resolved.parents:
            raise ValueError("CodeQL database source must be a run-owned directory")
        result.append((resolved, _argument(argv, "--database")))
    elif database_source is not None:
        raise ValueError("CodeQL database_source is supported only for query and export actions")
    return result


def _collect(client: _WindowsDockerClient, container_id: str, action: str, argv: Sequence[str],
             scratch: Path) -> None:
    if action == "inventory":
        output = PurePosixPath(_argument(argv, "--output"))
        client.stream_out(container_id, _guest(output.as_posix()), scratch / output.parent)
    elif action == "database":
        name = _argument(argv, "--database")
        client.stream_out(container_id, _guest(name), scratch / name, strip_root=PurePosixPath(name).name)
        client.stream_out(container_id, _guest("database-summary.json"), scratch)
    elif action == "query":
        parent = PurePosixPath(_argument(argv, "--output")).parent
        client.stream_out(container_id, _guest(parent.as_posix()), scratch / parent, strip_root=parent.name)
    elif action == "export":
        name = _argument(argv, "--output-dir")
        client.stream_out(container_id, _guest(name), scratch / name, strip_root=PurePosixPath(name).name)


def _logs(client: _WindowsDockerClient, container_id: str) -> tuple[bytes, bytes]:
    result = subprocess.run([*client.prefix, "logs", container_id], stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=_LOG_SECONDS, check=False)
    if result.returncode != 0:
        raise RuntimeError("Windows CodeQL container logs are unavailable")
    return result.stdout, result.stderr


def _wait(client: _WindowsDockerClient, container_id: str, deadline: float, progress: Path) -> int | None:
    """Container exit code, or ``None`` when the action's time limit passes."""
    progress.parent.mkdir(parents=True, exist_ok=True)
    while True:
        client.deadline = min(deadline, time.monotonic() + _PROGRESS_SECONDS)
        try:
            return _wait_for_container_exit(client, container_id)
        except TimeoutError:
            if time.monotonic() >= deadline:
                return None
        try:
            tail = subprocess.run([*client.prefix, "logs", "--tail", "20", container_id],
                                  stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False)
            progress.write_bytes((tail.stdout + tail.stderr)[-65536:])
        except (OSError, subprocess.TimeoutExpired):
            pass


def _remove(client: _WindowsDockerClient, reference: str, track_key: str, *, finished: bool) -> None:
    with safety.cleanup_scope():
        try:
            subprocess.run([*client.prefix, "rm", "--force", "--volumes", reference],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=600, check=False)
            inspected = subprocess.run(
                [*client.prefix, "container", "inspect", "--format", "{{.Id}}", reference],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False)
            text = inspected.stderr.decode("utf-8", "replace")
            if inspected.returncode == 0 or not ("No such container" in text or "No such object" in text):
                raise RuntimeError(f"Windows CodeQL container removal is unconfirmed: {reference}")
        except BaseException as exc:
            resources.quarantine_resources("windows_codeql_removal_unconfirmed")
            if not finished:
                raise RuntimeError(f"Windows CodeQL container cleanup is unconfirmed: {reference}") from exc
        else:
            resources.container_stopped(track_key)


def execute_windows(executor: Any, action: str, argv: Sequence[str], *, scratch: Path,
                    database_source: Path | None = None):
    with _slot(executor.settings.windows_analysis.concurrency):
        return _execute(executor, action, list(argv), scratch, database_source)


def _execute(executor: Any, action: str, argv: list[str], scratch: Path, database_source: Path | None):
    from .runtime import (
        EXECUTION_SCHEMA, CodeQLExecution, _bounded_stream, _stamp, action_resources, action_timeout,
        batch_export_timeout_seconds, compile_cache_volume, write_output_json,
    )
    settings, image, run_root = executor.settings, executor.image, executor.run_root
    windows = settings.windows_analysis
    if windows is None or not windows.enabled or image.image_id != windows.docker_image_id:
        raise ValueError("Windows CodeQL image declaration changed before execution")
    scratch.mkdir(parents=True, exist_ok=True)
    inputs = _inputs(action, argv, scratch, database_source, run_root.resolve())
    timeout = action_timeout(settings, action)
    threads, ram_mb = action_resources(settings, action)
    cpu_count, memory_mb = windows.cpu_count or threads, ram_mb + windows.memory_overhead_mb
    staged_query = action == "query" and query_runner.is_staged(scratch)
    source_only = action == "database" and source_only_runner.is_staged(scratch)
    if action == "export" and (scratch / _BATCH_RUNNER).is_file():
        command = [GUEST_BATCH_RUNNER, "export", "--precompiled"]
        if "--batch-timeout-seconds" not in argv:
            command += ["--batch-timeout-seconds", str(batch_export_timeout_seconds(timeout))]
        if "--export-timeout-seconds" not in argv:
            command += ["--export-timeout-seconds", str(timeout)]
        command += argv
    elif staged_query:
        command = [_guest(f"{query_runner.STAGED_DIRECTORY}/{query_runner.STAGED_NAME}"),
                   *query_runner.limit_arguments(timeout), action, *argv]
    elif source_only:
        command = [_guest(f"{source_only_runner.STAGED_DIRECTORY}/{source_only_runner.STAGED_NAME}"), action, *argv]
    else:
        command = [GUEST_RUNNER, action, *argv]
    logs = f"executions/{action}"
    started, monotonic = _stamp(), time.monotonic()
    client = _WindowsDockerClient(windows, monotonic + _TRANSFER_SECONDS)
    if client.verify_daemon_and_image() != image.image_id:
        raise ValueError("Windows CodeQL image identity changed before execution")
    cache = None
    if (action in _CACHED_ACTIONS and image.component_release_id is not None
            and image.runner_release_id is not None):
        cache = compile_cache_volume(image, run_root)
        client.checked("volume", "create", "--label", "appsec-review=codeql-compile-cache", cache)
    name = f"{CONTAINER_PREFIX}{uuid4().hex}"
    track_key = f"{windows.docker_context or windows.docker_host or 'windows'}:{name}"
    resources.track_container(track_key)
    container_id: str | None = None
    finished = False
    try:
        container_id = client.checked(
            "create", "--pull=never", "--platform", "windows/amd64", "--name", name,
            "--label", f"{CONTAINER_LABEL}={action}", f"--isolation={windows.isolation}",
            f"--network={windows.docker_network}", "--storage-opt", f"size={windows.disk_gb}G",
            "--restart=no", f"--cpu-count={cpu_count}", f"--memory={memory_mb}m",
            *(("--mount", f"type=volume,source={cache},target={GUEST_COMPILE_CACHE}") if cache else ()),
            "--entrypoint", GUEST_PYTHON, image.image_id, *command).decode("ascii").strip()
        if not _SHA_HEX_RE.fullmatch(container_id):
            raise ValueError("Invalid container ID returned by Windows Docker create")
        _send(client, container_id, inputs)
        client.checked("start", container_id)
        code = _wait(client, container_id, time.monotonic() + timeout, scratch / logs / "progress.log")
        timed_out = code is None
        stdout, stderr = _logs(client, container_id)
        stdout_sha, stdout_total, stdout_truncated, stdout_tail = _bounded_stream(
            scratch, f"{logs}/stdout.bin", stdout, settings.output_bytes)
        stderr_sha, stderr_total, stderr_truncated, stderr_tail = _bounded_stream(
            scratch, f"{logs}/stderr.bin", stderr, settings.output_bytes)
        if safety.active():
            write_output_json(scratch, f"{logs}/partial-receipt.json", {
                "schema": EXECUTION_SCHEMA, "action": action, "image_id": image.image_id,
                "started_at": started, "completed_at": _stamp(),
                "duration_ms": max(0, int((time.monotonic() - monotonic) * 1000)),
                "exit_code": code, "timed_out": timed_out, "cleanup": "PENDING",
                "container": name, "volume": None})
            # As on Linux, a failed source-only extraction is a reported gap and does not stop the run.
            if (timed_out or code != 0) and not source_only:
                safety.latch(f"CodeQL {action} failed; evidence: {scratch / logs}", action=f"codeql.{action}")
        client.deadline = time.monotonic() + _TRANSFER_SECONDS
        if action == "query" and not timed_out:
            try:
                client.stream_out(container_id, _guest("query-timings.json"), scratch)
            except (RuntimeError, ValueError, OSError, tarfile.TarError):
                pass  # The runner writes timings on a best-effort basis.
        if code == 0:
            _collect(client, container_id, action, argv, scratch)
        finished = True
    finally:
        _remove(client, container_id or name, track_key, finished=finished)
    safety.check_running()
    duration_ms, completed = max(0, int((time.monotonic() - monotonic) * 1000)), _stamp()
    log_root = (scratch / logs).relative_to(run_root)
    result = CodeQLExecution(
        EXECUTION_SCHEMA, action, image.image_id, image.image_tag,
        hashlib.sha256(canonical_json(argv)).hexdigest(), code, timed_out, started, completed, duration_ms,
        (log_root / "stdout.bin").as_posix(), (log_root / "stderr.bin").as_posix(), stdout_sha, stderr_sha,
        stdout_total, stderr_total, stdout_truncated, stderr_truncated, stdout_tail, stderr_tail,
        {"platform": "windows", "isolation": windows.isolation, "network": windows.docker_network,
         "root_filesystem": "disposable", "user": "image-default", "tmp_executable": True, "cap_drop": [],
         "no_new_privileges": False, "threads": threads, "ram_mb": ram_mb, "memory_mb": memory_mb,
         "cpu_count": cpu_count, "timeout_seconds": timeout,
         **({"batch_timeout_seconds": batch_export_timeout_seconds(timeout)} if action == "export" else {}),
         **(query_runner.limit_record(timeout) if staged_query else {}),
         "runner_source": image.runner_source, "runner_release_id": image.runner_release_id,
         "output_bytes": settings.output_bytes, "capture_mode": "head-tail",
         "database_storage": "container-copy",
         "compile_cache": "persistent-docker-volume" if cache else "none",
         "compile_cache_reason": ("declared_release" if cache else "missing_release"
                                  if action in _CACHED_ACTIONS else "not_applicable")})
    write_output_json(scratch, f"{logs}/receipt.json", asdict(result))
    return result
