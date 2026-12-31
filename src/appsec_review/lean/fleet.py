"""Run ``tool-lean`` on the server fleet instead of in a container on this machine.

The fleet client is a folder outside this repository, named by ``APPSEC_REVIEW_LEAN_FLEET``. It queues a run through
files, waits, and copies changed files back. This executor asks for the same limits as a local scanner container and
compares them with what Docker recorded on the server. A run without exactly those limits is an error, not a result.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any

from appsec_review.container_runtime.catalog import ToolImage
from appsec_review.container_runtime.executor import (
    FILE_SIZE_SIGNAL_EXIT,
    ContainerExecutor,
    ExecutionRequest,
    ExecutionResult,
    Mount,
    _stamp,
)
from appsec_review.container_runtime.output_files import output_sha256, write_output, write_output_json
from appsec_review.runtime import execution_safety as safety

LEAN_FLEET_ENV = "APPSEC_REVIEW_LEAN_FLEET"
# The fleet starts a run again, on another server if it can, until it has a result or has tried this often.
FLEET_ATTEMPTS = 3
_BRIDGE = Path(__file__).with_name("fleet_bridge.py")
_CLIENT_FILES = ("fleet.py", "common.py")
_UNIT_MB = {"m": 1, "g": 1024}


class LeanFleetError(RuntimeError):
    """The fleet gave no usable result. This says nothing about the Lean code that was sent."""


def fleet_root() -> Path:
    """The configured fleet client folder."""
    configured = os.environ.get(LEAN_FLEET_ENV)
    if not configured:
        raise LeanFleetError(f"this Lean check runs only on the server fleet, and {LEAN_FLEET_ENV} is not set; "
                             "set it to the folder that holds fleet.py")
    root = Path(configured)
    if not root.is_absolute() or not (root / "fleet.py").is_file():
        raise LeanFleetError(f"Lean is set to run on the server fleet, but {LEAN_FLEET_ENV}={configured} "
                             "is not an absolute path to a folder that holds fleet.py")
    return root


def _megabytes(limit: str) -> int:
    return int(limit[:-1]) * _UNIT_MB[limit[-1]]


def _refuse_outside_links(folder: Path) -> None:
    """The client takes nothing back into a folder with such a link, so say so before anything runs."""
    root = folder.resolve()
    for here, directories, files in os.walk(root):
        for name in (*directories, *files):
            path = Path(here, name)
            if path.is_symlink() and not path.resolve().is_relative_to(root):
                raise ValueError(f"scratch holds a link that leads out of it: {path.relative_to(root)}")


def _check_applied(applied: Any, expected: Mapping[str, Any]) -> None:
    """Compare Docker's own record of the container with the limits that were asked for."""
    if not isinstance(applied, Mapping):
        raise LeanFleetError("the server could not confirm the container's limits")
    found = {key: applied.get(key) for key in expected}
    found["security_opt"] = [str(item).removesuffix(":true") for item in applied.get("security_opt") or ()]
    found["mounts"] = sorted([mount["dst"], mount["writable"]] for mount in applied.get("mounts") or ())
    wrong = [f"{key} is {found[key]!r}, not {value!r}" for key, value in expected.items() if found[key] != value]
    if not re.fullmatch(r"[1-9][0-9]*(:[1-9][0-9]*)?", str(applied.get("user"))):
        wrong.append(f"user is {applied.get('user')!r}, which is not a plain user")
    if wrong:
        raise LeanFleetError("the server ran the container with other limits: " + "; ".join(wrong))


class FleetExecutor(ContainerExecutor):
    """``ContainerExecutor`` whose containers run on the fleet. It keeps the same checks, limits and receipts."""

    def command(self, argv: tuple[str, ...]) -> tuple[str, ...]:
        """What the container starts for a checked request."""
        return argv

    def resolve_image(self, tool: ToolImage) -> str:
        """Use the host pin as it is; this machine needs its own copy of the image only when there is no pin."""
        if tool.expected_image_id is None:
            return super().resolve_image(tool)
        self._verify_signature(tool, tool.expected_image_id)
        return tool.expected_image_id

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        # No local CPU or memory is reserved: the fleet schedules the run on a server.
        with safety.operation(f"scanner.{request.tool_id}"):
            safety.check_running()
            return self._execute(request)

    def _execute(self, request: ExecutionRequest) -> ExecutionResult:
        tool = self.catalog.tool(request.tool_id)
        if request.measurement is not None:
            raise ValueError("the fleet has no resource measurement")
        root = fleet_root()
        _, mounts = self._validate(request, tool)
        _refuse_outside_links(request.scratch_root)
        request = replace(request, argv=self.command(request.argv))
        memory = request.memory or tool.memory
        if request.memory_swap not in (None, memory):
            raise ValueError("the fleet sets the swap limit to the memory limit")
        (tmpfs,) = self.catalog.policy["tmpfs"]
        tmp_path, _, tmp_options = str(tmpfs).partition(":")
        if tmp_path != "/tmp":
            raise ValueError("the fleet offers a tmpfs on /tmp only")
        image_id = self.resolve_image(tool)
        memory_mb = _megabytes(memory)
        clients = {name: hashlib.sha256((root / name).read_bytes()).hexdigest()
                   for name in _CLIENT_FILES if (root / name).is_file()}
        started = _stamp()
        try:
            result = self._run_on_fleet({
                "fleet_root": str(root),
                "argv": list(request.argv),
                "mounts": [[str(mount.source.resolve()), mount.target, "ro" if mount.read_only else "rw"]
                           for mount in mounts],
                "options": {
                    "workdir": request.working_directory, "env": dict(request.environment or {}),
                    "memory_mb": memory_mb, "cpus": float(tool.cpus), "timeout": tool.timeout_seconds,
                    "image": image_id, "pids": tool.pids_limit, "tmp": tmp_options,
                    "file_size_bytes": request.file_size_limit_bytes,
                },
            }, wait_seconds=self.catalog.admission_timeout_seconds + FLEET_ATTEMPTS * tool.timeout_seconds)
            status = result.get("status")
            # At "output_limit" the server killed the container, after more output than is kept here.
            if status not in {"ok", "exit", "timeout", "oom", "output_limit"}:
                raise LeanFleetError(f"the run ended without a result ({status})")
            applied = result.get("applied")
            _check_applied(applied, {
                "image_id": image_id, "network": "none", "read_only_root": True, "cap_drop": ["ALL"],
                "security_opt": ["no-new-privileges"], "memory_bytes": memory_mb * 1024 ** 2,
                "memory_swap_bytes": memory_mb * 1024 ** 2, "cpus": float(tool.cpus), "pids": tool.pids_limit,
                "tmpfs": {tmp_path: tmp_options}, "file_size_bytes": request.file_size_limit_bytes,
                "mounts": sorted([mount.target, not mount.read_only] for mount in mounts),
            })
            exit_code = result.get("exit_code")
            if status in {"ok", "exit"} and type(exit_code) is not int:
                raise LeanFleetError("the run ended without an exit code")
        finally:
            request.scratch_root.resolve().chmod(0o755)
        return self._write_receipt(request, tool, mounts, result, image_id=image_id, memory=memory, started=started,
                                   clients=clients)

    def _run_on_fleet(self, call: Mapping[str, Any], *, wait_seconds: int) -> dict[str, Any]:
        environment = {name: os.environ[name] for name in ("PATH", "TMPDIR", "LEAN_FLEET_SPOOL") if name in os.environ}
        process = subprocess.Popen([sys.executable, "-I", "-S", str(_BRIDGE)], env=environment, text=True,
                                   encoding="utf-8", errors="replace", stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE)
        deadline = time.monotonic() + wait_seconds
        payload: str | None = json.dumps(call)
        try:
            while True:
                try:
                    stdout, stderr = process.communicate(payload, timeout=1)
                    break
                except subprocess.TimeoutExpired:
                    payload = None
                safety.check_running()
                if time.monotonic() > deadline:
                    raise LeanFleetError(f"no result from the fleet within {wait_seconds} seconds")
        except BaseException:
            # SIGTERM first: a killed client could not cancel the run on the server.
            process.terminate()
            try:
                process.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
            raise
        try:
            answer = json.loads(stdout)
        except ValueError:
            raise LeanFleetError(f"the fleet client stopped with code {process.returncode}: {stderr[-400:]}") from None
        if "error" in answer:
            raise LeanFleetError(f"the fleet gave no result: {answer['error']}")
        return answer["result"]

    def _write_receipt(self, request: ExecutionRequest, tool: ToolImage, mounts: tuple[Mount, ...],
                       result: Mapping[str, Any], *, image_id: str, memory: str, started: str,
                       clients: Mapping[str, str]) -> ExecutionResult:
        raw = request.scratch_root / "raw"
        receipt_path = request.scratch_root / "execution.json"
        stdout, stderr = (str(result.get(name) or "").encode("utf-8") for name in ("stdout", "stderr"))
        kept_stdout, kept_stderr = stdout[:tool.output_bytes], stderr[:tool.output_bytes]
        write_output(request.scratch_root, "raw/stdout.bin", kept_stdout)
        write_output(request.scratch_root, "raw/stderr.bin", kept_stderr)
        execution = ExecutionResult(
            schema="appsec-review/container-execution/1", tool_id=tool.tool_id,
            image_tag=tool.tag, image_id=image_id, image_digest=image_id,
            argv_identity=hashlib.sha256(json.dumps(request.argv, separators=(",", ":")).encode()).hexdigest(),
            mounts=tuple({
                "source": str(mount.source.resolve()), "target": mount.target,
                "runtime_source": "copy on the server", "read_only": mount.read_only,
            } for mount in mounts),
            limits={
                "network": "none", "user": result["applied"]["user"], "root_filesystem": "read-only",
                "cap_drop": ["ALL"], "no_new_privileges": True, "cpus": tool.cpus,
                "memory": memory, "memory_source": "request" if request.memory else "catalog",
                "memory_swap": memory, "pids": tool.pids_limit, "tmpfs": list(self.catalog.policy["tmpfs"]),
                "timeout_seconds": tool.timeout_seconds,
                "admission_timeout_seconds": self.catalog.admission_timeout_seconds,
                "stdout_bytes": tool.output_bytes, "stderr_bytes": tool.output_bytes,
                "file_size_bytes": request.file_size_limit_bytes,
            },
            started_at=started, completed_at=_stamp(), exit_code=result.get("exit_code"),
            timed_out=result["status"] == "timeout", oom_killed=result["status"] == "oom",
            stdout_truncated=len(stdout) > tool.output_bytes, stderr_truncated=len(stderr) > tool.output_bytes,
            stdout_path=(raw / "stdout.bin").relative_to(self.run_root).as_posix(),
            stderr_path=(raw / "stderr.bin").relative_to(self.run_root).as_posix(),
            receipt_path=receipt_path.relative_to(self.run_root).as_posix(),
            environment_sha256={key: hashlib.sha256(value.encode("utf-8")).hexdigest()
                                for key, value in sorted((request.environment or {}).items())},
            file_size_limit_bytes=request.file_size_limit_bytes,
            # A shell reports its child's signal this way. A command that handles the failed write itself does not.
            file_size_limit_reached=(request.file_size_limit_bytes is not None
                                     and result.get("exit_code") == FILE_SIZE_SIGNAL_EXIT),
            argv=tuple(request.argv),
        )
        write_output_json(request.scratch_root, "execution.json", {
            **asdict(execution), "terminal_status": execution.terminal_status,
            "stdout_sha256": output_sha256(kept_stdout), "stderr_sha256": output_sha256(kept_stderr),
            "fleet": {"run_id": result.get("id"), "server": result.get("box"), "status": result["status"],
                      "attempts": result.get("attempts"), "container_seconds": result.get("seconds"), "applied": result["applied"],
                      "client_sha256": dict(clients)},
        })
        accepted = execution.exit_code in request.accepted_exit_codes or (
            request.expected_nonzero is not None
            and request.expected_nonzero(execution.exit_code, stdout, stderr))
        safety.failed_result(execution.timed_out or execution.oom_killed or not accepted,
                             f"{tool.tool_id} execution failed; evidence: {receipt_path}",
                             action=f"scanner.{tool.tool_id}")
        return execution
