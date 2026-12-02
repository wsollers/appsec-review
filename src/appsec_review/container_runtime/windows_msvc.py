"""Compile-only Docker transport from Linux to an operator-owned Windows daemon.

Requires a stable dedicated Docker context, local pinned worker image, null network,
Hyper-V and size-limited Windows layers. Linux needs Docker CLI, util-linux prlimit,
procfs and private local staging. The direct CLI has no native-broker fallback.
Both copies use stopped containers. Only the image worker selects compiler argv.
"""
from __future__ import annotations

from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import time
from uuid import uuid4

from appsec_review.config.native_dagster import native_execution_requested
from appsec_review.config.windows_msvc import WindowsMsvcProfile
from appsec_review.runtime import execution_safety as safety, resources
from appsec_review.signing.policy import default_image_verifier

from . import windows_msvc_transfer as transfer


_ENTRYPOINT = [
    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "-NoLogo", "-NoProfile",
    "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", r"C:\msvc-worker\worker.ps1",
]
_ACTION = "build.windows_msvc"
_LABEL = "org.appsec-review.msvc-request"
_CLI_LIMIT = 65536
_SHA = re.compile(r"[0-9a-f]{64}")


class _Clock:
    def __init__(self, timeout: int):
        self.deadline = time.monotonic() + timeout
        self.next_poll = 0.0

    def remaining(self) -> float:
        now = time.monotonic()
        if now >= self.deadline:
            raise TimeoutError("Windows build deadline exceeded")
        if now >= self.next_poll:
            safety.check_running()
            self.next_poll = now + 0.25
        return self.deadline - now


class _Docker:
    def __init__(self, profile: WindowsMsvcProfile, clock: _Clock):
        self.profile = profile
        self.clock = clock

    def call(self, *args: str, output=None, file_limit: int | None = None, cleanup: bool = False):
        if native_execution_requested():
            raise RuntimeError("native broker cannot authorize this Docker context")
        argv = ["docker", "--context", self.profile.docker_context, *args]
        if file_limit is not None:
            # The archive goes to a private regular file, never into Python capture or a CLI extractor.
            argv = ["prlimit", f"--fsize={file_limit}:{file_limit}", "--", *argv]
        timeout = 30 if cleanup else self.clock.remaining()
        code, out, err, timed_out = safety.run_process(argv, timeout, stdout=output, output_bytes=_CLI_LIMIT)
        if timed_out:
            raise TimeoutError(f"Windows daemon {args[0]} timed out")
        if len(out) > _CLI_LIMIT or len(err) > _CLI_LIMIT:
            raise ValueError(f"Windows daemon {args[0]} response exceeded limit")
        return code, out, err

    def checked(self, *args: str, **kwargs) -> bytes:
        code, out, _ = self.call(*args, **kwargs)
        if code != 0:
            raise RuntimeError(f"Windows Docker {args[0]} failed on context {self.profile.docker_context}")
        return out.strip()

    def verify_image(self) -> list[str]:
        context = json.loads(self.checked("context", "inspect", self.profile.docker_context,
                                          "--format", "{{json .}}"))
        endpoint = (context.get("Endpoints") or {}).get("docker") or {}
        host = endpoint.get("Host", "")
        tls = (context.get("TLSMaterial") or {}).get("docker") or []
        if (context.get("Name") != self.profile.docker_context or not isinstance(host, str)
                or not (host.startswith(("ssh://", "unix:///"))
                        or host.startswith("tcp://") and endpoint.get("SkipTLSVerify") is False
                        and {"ca.pem", "cert.pem", "key.pem"}.issubset(tls))):
            raise ValueError("Windows Docker requires a local socket, SSH or mutually authenticated TLS context")
        if self.checked("info", "--format", "{{.OSType}}") != b"windows":
            raise ValueError("the configured Docker daemon is not Windows")
        if self.checked("network", "inspect", "--format", "{{.Driver}}", "none") != b"null":
            raise ValueError("the Windows daemon lacks a disconnected null network")
        image = json.loads(self.checked("image", "inspect", "--format", "{{json .}}", self.profile.image_tag))
        config = image.get("Config") or {}
        if (image.get("Id") != self.profile.image_id or self.profile.image_tag not in (image.get("RepoTags") or [])
                or image.get("Os") != "windows"
                or image.get("Architecture") != "amd64" or config.get("User") != "ContainerUser"
                or config.get("Entrypoint") != _ENTRYPOINT or config.get("Cmd") or config.get("Volumes")):
            raise ValueError("Windows build image identity, architecture or worker configuration changed")
        default_image_verifier().verify(self.profile.image_id, reference=self.profile.image_tag)
        return config.get("Env") or []

    def archive(self, container: str, guest: str, path: Path, limit: int) -> None:
        with path.open("xb") as writer:
            self.checked("cp", container + ":" + guest, "-", output=writer, file_limit=limit)

    def _remove(self, name: str, container: str | None, identity: str) -> None:
        # A lost create reply may still have created the worker. Never delete a name collision.
        if container is None:
            fmt = '{{.Id}} {{index .Config.Labels "' + _LABEL + '"}} {{.Image}}'
            row = self.checked("container", "inspect", "--format", fmt, name, cleanup=True).decode().split()
            if len(row) != 3 or not _SHA.fullmatch(row[0]) or row[1:] != [identity, self.profile.image_id]:
                raise RuntimeError("unconfirmed Windows container ownership")
            container = row[0]
        self.call("rm", "--force", "--volumes", container, cleanup=True)
        code, _, err = self.call("container", "inspect", "--format", "{{.Id}}", container, cleanup=True)
        absent = {f"{prefix}No such {kind}: {container}".encode() for kind in ("container", "object")
                  for prefix in ("", "Error: ", "Error response from daemon: ")}
        if code != 1 or err.strip() not in absent:
            raise RuntimeError("Windows container absence is unconfirmed")

    @contextmanager
    def worker(self, identity: str, image_environment: list[str]):
        name = "appsec-msvc-" + uuid4().hex
        key = self.profile.docker_context + ":" + name
        container = None
        resources.track_container(key)
        try:
            value = self.checked(
                "create", "--pull=never", "--platform", "windows/amd64", "--name", name,
                "--label", f"{_LABEL}={identity}", "--isolation=hyperv", "--network=none",
                "--user=ContainerUser", "--cpu-count=2", "--memory=4g", "--storage-opt", "size=20G",
                "--log-driver=none", "--no-healthcheck", "--restart=no",
                self.profile.image_id).decode("ascii")
            if not _SHA.fullmatch(value):
                raise ValueError("invalid Windows Docker create response")
            container = value
            observed = json.loads(self.checked("container", "inspect", "--format", "{{json .}}", container))
            host = observed.get("HostConfig") or {}
            config = observed.get("Config") or {}
            if (observed.get("Id") != container or observed.get("Image") != self.profile.image_id
                    or observed.get("State", {}).get("Status") != "created" or observed.get("Mounts")
                    or config.get("Entrypoint") != _ENTRYPOINT or config.get("Cmd")
                    or config.get("User") != "ContainerUser" or config.get("Volumes")
                    or sorted(config.get("Env") or []) != sorted(image_environment)
                    or (config.get("Labels") or {}).get(_LABEL) != identity
                    or (config.get("Healthcheck") or {}).get("Test") != ["NONE"]
                    or host.get("Isolation") != "hyperv" or host.get("NetworkMode") != "none"
                    or set((observed.get("NetworkSettings") or {}).get("Networks") or {}) - {"none"}
                    or host.get("CpuCount") != 2 or host.get("Memory") != 4 * 1024**3
                    or (host.get("StorageOpt") or {}).get("size", "").lower() != "20g"
                    or (host.get("LogConfig") or {}).get("Type") != "none"
                    or (host.get("RestartPolicy") or {}).get("Name") != "no"
                    or host.get("Binds") or host.get("VolumesFrom") or host.get("Devices")
                    or host.get("Privileged")):
                raise ValueError("created Windows worker violates the isolation contract")
            yield container
        finally:
            with safety.cleanup_scope():
                try:
                    self._remove(name, container, identity)
                except BaseException as exc:
                    resources.quarantine_resources("windows_msvc_removal_unconfirmed")
                    raise RuntimeError(f"Windows cleanup unconfirmed: context={self.profile.docker_context} "
                                       f"name={name} id={container or 'unknown'}") from exc
                resources.container_stopped(key)


def _dir(path: Path, stack: ExitStack, *, create: bool = False) -> int:
    """Anchor a Linux directory with no symlink traversal, including its ancestors."""
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    fd = os.open("/", flags)
    try:
        for index, part in enumerate(path.parts[1:], 2):
            if create and index == len(path.parts):
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
    except BaseException:
        os.close(fd)
        raise
    stack.callback(os.close, fd)
    return fd


def build_msvc(profile: WindowsMsvcProfile, *, workspace: Path, destination: Path, project: str,
               project_sha256: str, request_identity: str, timeout_seconds: int) -> dict:
    """Build the pinned Release|x64 descriptor. Only a verified, removed worker can publish."""
    if not sys.platform.startswith("linux") or native_execution_requested():
        raise RuntimeError("Windows Docker transport requires Linux direct Docker; native broker unsupported")
    if (type(profile) is not WindowsMsvcProfile or type(timeout_seconds) is not int
            or not 1 <= timeout_seconds <= 86400
            or not all(isinstance(s, str) and _SHA.fullmatch(s) for s in (project_sha256, request_identity))):
        raise ValueError("invalid Windows build profile, identity or timeout")
    workspace, destination = Path(workspace).absolute(), Path(destination).absolute()
    if (".." in workspace.parts or ".." in destination.parts or workspace.is_relative_to(destination)
            or destination.is_relative_to(workspace)):
        raise ValueError("Windows source and return directories must be disjoint")
    # Reservation covers both transfers, the build and cleanup; all subprocesses are permit-bound.
    clock = _Clock(timeout_seconds)
    with resources.reserve_execution(cpu="2", memory="4g", action=_ACTION, timeout_seconds=timeout_seconds):
        with ExitStack() as stack:
            src = _dir(workspace, stack)
            dest = _dir(destination, stack, create=True)
            transfer.native_mount(dest)
            root = Path(f"/proc/self/fd/{dest}")
            info = os.fstat(dest)
            with os.scandir(dest) as children:
                if (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700
                        or next(children, None) is not None):
                    raise ValueError("Windows result destination must be a fresh private directory (0700)")
            scratch = root / ".msvc-transfer"
            scratch.mkdir(mode=0o700)
            stack.callback(shutil.rmtree, scratch)
            upload = scratch / "upload"
            upload.mkdir(mode=0o700)
            inputs = transfer.stage_source(src, upload / "src", project, project_sha256, clock.remaining)
            request = {
                "schema": "appsec-review/msvc-request/1", "request_identity": request_identity,
                "configuration": "Release", "platform": "x64", "project": project,
                "project_sha256": project_sha256, "toolset_version": profile.toolset_version,
                "sdk_version": profile.sdk_version, "cl_sha256": profile.cl_sha256,
                "link_sha256": profile.link_sha256,
            }
            (upload / "request.json").write_bytes(json.dumps(request, sort_keys=True).encode("ascii"))
            docker = _Docker(profile, clock)
            image_environment = docker.verify_image()
            archive = scratch / "return.tar"
            with docker.worker(request_identity, image_environment) as container:
                docker.archive(container, r"C:\work", scratch / "empty.tar", _CLI_LIMIT)
                transfer.check_empty_work(scratch / "empty.tar", clock.remaining)
                local_upload = f"/proc/{os.getpid()}/fd/{dest}/{scratch.name}/upload/."
                docker.checked("cp", local_upload, container + r":C:\work")
                docker.checked("start", container)
                if docker.checked("wait", container) != b"0":
                    raise RuntimeError("Windows worker failed to complete the result protocol")
                docker.archive(container, r"C:\work\result", archive, transfer.ARCHIVE_LIMIT)
            accepted = scratch / "accepted"
            result = transfer.receive(archive, accepted, request_identity, inputs, clock.remaining)
            clock.remaining()
            with os.scandir(dest) as children:
                if (not os.path.samestat(destination.stat(follow_symlinks=False), info)
                        or any(p.name != scratch.name for p in children)):
                    raise ValueError("Windows return destination changed")
            accepted.rename(root / "result")
            (root / "result").chmod(0o500)
            safety.failed_result(result["status"] == "FAILED", "Windows MSVC compilation failed", action=_ACTION)
            return result
