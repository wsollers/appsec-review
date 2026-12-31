"""One Windows container for one linked binary. It is removed afterwards, with the index in it."""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any

from appsec_review.codeql import windows_runtime
from appsec_review.config.linked_binary_index import LinkedBinarySettings
from appsec_review.container_runtime.windows_codeql_build import _WindowsDockerClient
from appsec_review.jobs.job_codeql_analysis import batch_export
from appsec_review.jobs.job_program_reachability import pack_runner
from appsec_review.reachability import peelf_index, recorded_index
from appsec_review.runtime import resources
from appsec_review.runtime import execution_safety as safety
from appsec_review.storage import file_sha256
from appsec_review.storage.lock import FileLock, LockUnavailable

from . import index_runner
from .selection import Binary

# Where containers/tools/peelf-index puts the tool.
TOOL = r"C:\peelf-index\peelf-index.exe"
_WORK = r"C:\work"
# The files that run in the container. Another version of one of them can read the same index differently.
PROGRAMS = tuple(Path(str(module.__file__)) for module in (index_runner, peelf_index, recorded_index, pack_runner, batch_export))
# Reading the index and starting the container come on top of the time for the export.
_READING_SECONDS = 7200
_TRANSFER_SECONDS = 3600
_GIB = 1024 ** 3
_MOST_LOG = 200_000
_ID = re.compile(r"[0-9a-f]{64}")
_NAME = "appsec-linked-binary-"
_MARK = re.compile(rf"{_NAME}[0-9a-f]{{32}}\.lock")


def host_memory_mb(settings: LinkedBinarySettings) -> int:
    """The memory of the Windows container host, or 0 if Docker doesn't tell it."""
    client = _WindowsDockerClient(settings, time.monotonic() + 120)
    total = client.checked("info", "--format", "{{.MemTotal}}").strip()
    return int(total) // 1024 ** 2 if total.isdigit() else 0


def _docker(settings: LinkedBinarySettings) -> str:
    return settings.docker_context or settings.docker_host or "windows"


def marks_folder(metadata_root: Path, settings: LinkedBinarySettings) -> Path:
    """Has a file for each container of this job on that Docker. The process that uses the container holds the file's lock."""
    return metadata_root / "linked-binary-containers" / hashlib.sha256(_docker(settings).encode()).hexdigest()[:16]


@contextmanager
def _marked(marks: Path, name: str) -> Iterator[Path]:
    # It gets the name that remove_leftovers looks for when it has its lock.
    with FileLock(marks / f"{name}.new") as lock:
        yield lock.path.rename(marks / f"{name}.lock")


def remove_leftovers(marks: Path, settings: LinkedBinarySettings) -> tuple[list[str], str]:
    """Removes the containers whose process was killed, with their volumes. Their names, and why it stopped before the end.

    The system ends the lock with the process. So a file whose lock is held is of a container in use, and it stays.
    """
    removed: list[str] = []
    try:
        for path in sorted(marks.glob("*.lock")):
            if _MARK.fullmatch(path.name):
                with suppress(LockUnavailable), FileLock(path):
                    client = _WindowsDockerClient(settings, time.monotonic() + _TRANSFER_SECONDS)
                    windows_runtime._remove(client, path.stem, f"{_docker(settings)}:{path.stem}", finished=False)
                    path.unlink(missing_ok=True)
                    removed.append(path.stem)
    except Exception as exc:    # The binaries can be read all the same, and the next start tries again.
        return removed, f"{type(exc).__name__}: {exc}"
    return removed, ""


def _request(binary: Binary, settings: LinkedBinarySettings, memory_mb: int, wait_seconds: int) -> dict[str, Any]:
    return {
        "tool": TOOL, "tool_sha256": settings.tool_sha256, "seconds": settings.timeout_seconds, "threads": settings.threads,
        "binary": binary.image.file_name, "binary_sha256": binary.image.sha256,
        "symbols": binary.symbols.file_name, "symbols_sha256": binary.symbols.sha256,
        "disk_mb": settings.free_disk_mb, "ram_mb": settings.memory_mb,
        # The limit leaves room. An export needs far less, so it doesn't wait until the host has all of that free.
        "enough_ram_mb": min(settings.memory_mb, pack_runner.LEAST_MB),
        "memory_wait_seconds": wait_seconds, "memory_overhead_mb": 0, "host_memory_mb": memory_mb,
        "windows_host": settings.isolation != "hyperv"}


def run(binary: Binary, settings: LinkedBinarySettings, folder: Path, *, marks: Path, unit_id: str, memory_mb: int, wait_seconds: int,
        seconds_left: float, progress: Path, started: Callable[[str], None] = lambda name: None) -> tuple[dict[str, Any], Path | None]:
    """How the export of one binary ended, and its recording if there is one. ``folder`` must be new.

    The container is ended after ``seconds_left``. Only copying its answer and removing it can take longer.

    RuntimeError if Docker fails, TimeoutError if the container takes too long, ValueError if its answer can't be used.
    """
    end = time.monotonic() + seconds_left
    folder.mkdir(parents=True)
    request = folder / index_runner.REQUEST
    request.write_text(json.dumps(_request(binary, settings, memory_mb, wait_seconds), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    client = _WindowsDockerClient(settings, min(end, time.monotonic() + _TRANSFER_SECONDS))
    if (found := client.verify_daemon_and_image()) != settings.docker_image_id:
        raise ValueError(f"the image {settings.docker_image} has the ID {found}, not the configured one")
    name = f"{_NAME}{uuid.uuid4().hex}"
    track_key = f"{_docker(settings)}:{name}"
    with _marked(marks, name) as mark:
        resources.track_container(track_key)
        container_id, finished = "", False
        # The inputs and what the container's own files need. The index goes to a volume, which isn't limited by this.
        disk_gb = max(20, (binary.image.size + binary.symbols.size) // _GIB + 11)
        try:
            container_id = client.checked(
                "create", "--pull=never", "--platform", "windows/amd64", "--name", name,
                "--label", f"appsec-review.unit={unit_id}", f"--isolation={settings.isolation}", f"--network={settings.docker_network}",
                "--storage-opt", f"size={disk_gb}G", "--restart=no", f"--cpu-count={settings.threads}", f"--memory={settings.memory_mb}m",
                "--mount", f"type=volume,target={_WORK}", "--entrypoint", windows_runtime.GUEST_PYTHON, settings.docker_image_id, "-I",
                rf"{windows_runtime.GUEST_SCRATCH}\{index_runner.STAGED}\{Path(index_runner.__file__).name}",
                windows_runtime.GUEST_SCRATCH, _WORK).decode("ascii").strip()
            if not _ID.fullmatch(container_id):
                raise ValueError("Windows Docker did not return a container ID")
            # The build chose the names of its files, so they get others, in a folder without programs.
            windows_runtime._send(client, container_id, [
                *((path, f"{index_runner.STAGED}/{path.name}") for path in (request, *PROGRAMS)),
                (binary.image.path, f"{index_runner.TARGET}/{index_runner.IMAGE_FILE}"),
                (binary.symbols.path, f"{index_runner.TARGET}/{index_runner.SYMBOLS_FILE}")])
            client.checked("start", container_id)
            started(name)
            now = time.monotonic()
            limit = min(max(0, end - now), wait_seconds + settings.timeout_seconds + _READING_SECONDS)
            code = windows_runtime._wait(client, container_id, now + limit, progress)
            client.deadline = time.monotonic() + _TRANSFER_SECONDS
            for stream, content in zip(("stdout", "stderr"), windows_runtime._logs(client, container_id), strict=True):
                (folder / f"{stream}.log").write_bytes(content[-_MOST_LOG:])
            if code is None:
                raise TimeoutError(f"the container did not end within {limit:.0f} seconds")
            if code != 0:
                raise ValueError(f"the program in the container ended with exit code {code}")
            output = folder / index_runner.OUTPUT
            client.stream_out(container_id, windows_runtime._guest(index_runner.OUTPUT), output, strip_root=index_runner.OUTPUT)
            finished = True
        finally:
            try:
                windows_runtime._remove(client, container_id or name, track_key, finished=False)
                mark.unlink(missing_ok=True)
            except RuntimeError:    # The job's next start removes it.
                if not finished:
                    raise
    safety.check_running()
    return _answer(output)


def _answer(output: Path) -> tuple[dict[str, Any], Path | None]:
    result = json.loads((output / index_runner.RESULT).read_bytes())
    if not isinstance(result, dict) or result.get("outcome") not in index_runner.OUTCOMES:
        raise ValueError("the container's result.json has no known outcome")
    if result["outcome"] != index_runner.INDEXED:
        return result, None
    recording = output / index_runner.RECORDING
    if not recording.is_file() or file_sha256(recording) != result.get("recording_sha256"):
        raise ValueError("the recording isn't the one that the container wrote")
    return result, recording


__all__ = ["PROGRAMS", "TOOL", "host_memory_mb", "marks_folder", "remove_leftovers", "run"]
