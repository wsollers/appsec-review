"""Execute an operator-declared Windows build script inside the pinned Windows CodeQL container."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import time
from typing import Any
from uuid import uuid4

from appsec_review.config.native_dagster import native_execution_requested
from appsec_review.config.windows_build_script import WindowsBuildScriptSettings
from appsec_review.runtime import execution_safety as safety, resources
from appsec_review.signing.policy import default_image_verifier
from appsec_review.storage import file_sha256

REQUEST_SCHEMA = "appsec-review/windows-codeql-build-request/1"
RESULT_SCHEMA = "appsec-review/windows-script-build/1"
_LABEL = "org.appsec-review.windows-codeql-request"
_WIN_DRIVE_SUBDIR_RE = re.compile(r"^([A-Za-z]):[\\/]([^\\/]+)")
_SHA_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_CLI_LIMIT = 262_144
_RUNNER_ARGV = [
    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    "-NoLogo",
    "-NoProfile",
    "-NonInteractive",
    "-ExecutionPolicy",
    "Bypass",
    "-File",
    r"C:\appsec\windows_codeql_runner.ps1",
]


@dataclass(frozen=True, slots=True)
class WindowsCodeQLBuildResult:
    build_id: str
    language: str
    image_tag: str
    image_id: str
    codeql_version: str
    archived_source_file_count: int
    database_dir: Path
    workspace_dir: Path
    artifacts: tuple[dict[str, Any], ...]
    elapsed_seconds: float
    raw_result: Mapping[str, Any]


def compute_windows_drive_mounts(
    settings: WindowsBuildScriptSettings,
) -> tuple[dict[str, str], list[tuple[str, str]]]:
    """Compute guest subst drive mappings and minimal host bind mounts for Windows paths."""
    candidates: list[str] = [settings.source_root, settings.working_directory]
    if _WIN_DRIVE_SUBDIR_RE.match(settings.script):
        norm_script = settings.script.replace("/", "\\")
        parent = norm_script.rsplit("\\", 1)[0]
        candidates.append(parent)
    candidates.extend(settings.mount_roots)
    for ad in settings.artifact_directories:
        if _WIN_DRIVE_SUBDIR_RE.match(ad):
            candidates.append(ad)

    drive_mappings: dict[str, str] = {}
    bind_mounts: list[tuple[str, str]] = []
    seen_sources: set[str] = set()

    for raw in candidates:
        m = _WIN_DRIVE_SUBDIR_RE.match(raw)
        if not m:
            continue
        drive = m.group(1).upper()
        top_seg = m.group(2)
        if drive == "C":
            raise ValueError(f"Windows container build path must reside on a data drive (D:..Z:), got {raw!r}")
        host_top = f"{drive}:\\{top_seg}"
        guest_drive_root = f"C:\\mounts\\drive_{drive.lower()}"
        guest_top = f"{guest_drive_root}\\{top_seg}"
        drive_mappings[drive] = guest_drive_root
        key = host_top.lower()
        if key not in seen_sources:
            seen_sources.add(key)
            bind_mounts.append((host_top, guest_top))

    return drive_mappings, bind_mounts


def build_container_request_payload(
    settings: WindowsBuildScriptSettings,
) -> tuple[dict[str, Any], list[tuple[str, str]]]:
    drive_mappings, bind_mounts = compute_windows_drive_mounts(settings)
    working_dir = settings.working_directory if settings.working_directory != "." else settings.source_root
    clean_cmd = " ".join(settings.clean_command) if settings.clean_command else ""
    payload: dict[str, Any] = {
        "schema": REQUEST_SCHEMA,
        "build_id": settings.id,
        "language": settings.language,
        "expected_codeql_version": "2.27.0",
        "source_root": settings.source_root.replace("/", "\\") if ":" in settings.source_root else settings.source_root,
        "working_directory": working_dir.replace("/", "\\") if ":" in working_dir else working_dir,
        "build_script": settings.script.replace("/", "\\") if ":" in settings.script else settings.script,
        "arguments": list(settings.arguments),
        "vcvars_mode": settings.vcvars_mode,
        "vcvars_path": settings.vcvars_path,
        "clean_command": clean_cmd,
        "environment": dict(settings.environment),
        "artifact_directories": list(settings.artifact_directories),
        "drive_mappings": drive_mappings,
        "threads": settings.threads,
        "ram_mb": settings.ram_mb,
        "max_parallel_compile_jobs": settings.max_parallel_compile_jobs,
        "min_compiled_files": settings.min_compiled_files,
        "timeout_seconds": settings.timeout_seconds,
        "stall_timeout_seconds": settings.stall_timeout_seconds,
    }
    return payload, bind_mounts


def safe_extract_tar_stream(
    stream: Any, destination: Path, *, strip_first_component: str | None = None
) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    resolved_dest = destination.resolve()
    with tarfile.open(fileobj=stream, mode="r|*") as archive:
        for member in archive:
            raw_name = member.name.replace("\\", "/").lstrip("/")
            if not raw_name:
                continue
            parts = PurePosixPath(raw_name).parts
            if ".." in parts:
                raise ValueError(f"Refusing unsafe tar member path: {member.name!r}")
            if strip_first_component is not None:
                if parts[0].lower() != strip_first_component.lower():
                    raise ValueError(f"Unexpected archive root {parts[0]!r}; expected {strip_first_component!r}")
                parts = parts[1:]
                if not parts:
                    continue
            if member.issym() or member.islnk() or member.ischr() or member.isblk() or member.isfifo():
                raise ValueError(f"Refusing non-regular tar member: {member.name!r}")
            target = (resolved_dest / Path(*parts)).resolve()
            if target != resolved_dest and resolved_dest not in target.parents:
                raise ValueError(f"Tar member escaped destination: {member.name!r}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                extracted = archive.extractfile(member)
                if extracted is None:
                    raise ValueError(f"Missing payload for regular tar member: {member.name!r}")
                with target.open("wb") as out_f:
                    while True:
                        chunk = extracted.read(1024 * 1024)
                        if not chunk:
                            break
                        out_f.write(chunk)


class _WindowsDockerClient:
    def __init__(self, settings: WindowsBuildScriptSettings, deadline: float):
        if native_execution_requested():
            raise RuntimeError("native broker cannot authorize Windows Docker context")
        self.settings = settings
        self.deadline = deadline
        if settings.docker_context:
            self.prefix = ["docker", "--context", settings.docker_context]
        elif settings.docker_host:
            self.prefix = ["docker", "-H", settings.docker_host]
        else:
            self.prefix = ["docker"]

    def _remaining(self, cleanup: bool = False) -> float:
        if cleanup:
            return 30.0
        now = time.monotonic()
        if now >= self.deadline:
            raise TimeoutError("Windows CodeQL container build deadline exceeded")
        safety.check_running()
        return max(1.0, self.deadline - now)

    def checked(self, *args: str, cleanup: bool = False, stdin_bytes: bytes | None = None) -> bytes:
        timeout = self._remaining(cleanup=cleanup)
        proc = subprocess.run(
            [*self.prefix, *args],
            input=stdin_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
        if len(proc.stdout) > _CLI_LIMIT or len(proc.stderr) > _CLI_LIMIT:
            raise ValueError(f"Windows Docker {args[0]} output exceeded metadata bound")
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"Windows Docker {args[0]} failed (exit {proc.returncode}): {err}")
        return proc.stdout.strip()

    def verify_daemon_and_image(self) -> str:
        if self.settings.docker_context:
            ctx = json.loads(
                self.checked("context", "inspect", self.settings.docker_context, "--format", "{{json .}}")
            )
            endpoint = (ctx.get("Endpoints") or {}).get("docker") or {}
            host = endpoint.get("Host", "")
            tls = (ctx.get("TLSMaterial") or {}).get("docker") or []
            if (
                ctx.get("Name") != self.settings.docker_context
                or not isinstance(host, str)
                or not (
                    host.startswith(("ssh://", "unix:///", "npipe://"))
                    or (
                        host.startswith("tcp://")
                        and endpoint.get("SkipTLSVerify") is False
                        and {"ca.pem", "cert.pem", "key.pem"}.issubset(tls)
                    )
                )
            ):
                raise ValueError(
                    "Windows Docker context requires local socket/pipe, SSH, or mutually authenticated TLS"
                )
        if self.checked("info", "--format", "{{.OSType}}") != b"windows":
            raise ValueError("Target Docker daemon is not a Windows container engine")
        img = json.loads(self.checked("image", "inspect", "--format", "{{json .}}", self.settings.docker_image))
        image_id = str(img.get("Id") or "")
        if img.get("Os") != "windows" or img.get("Architecture") != "amd64" or not image_id.startswith("sha256:"):
            raise ValueError("Windows CodeQL image OS/architecture is invalid")
        if self.settings.docker_image_id and image_id != self.settings.docker_image_id:
            raise ValueError(
                f"Windows CodeQL image_id mismatch: expected {self.settings.docker_image_id}, got {image_id}"
            )
        default_image_verifier().verify(image_id, reference=self.settings.docker_image)
        return image_id

    def copy_bytes_in(self, container: str, guest_dir: str, filename: str, payload: bytes) -> None:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            info = tarfile.TarInfo(name=filename)
            info.size = len(payload)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(payload))
        self.checked("cp", "-", f"{container}:{guest_dir}", stdin_bytes=buf.getvalue())

    def stream_out(
        self, container: str, guest_path: str, destination: Path, *, strip_root: str | None = None
    ) -> None:
        timeout = self._remaining()
        proc = subprocess.Popen(
            [*self.prefix, "cp", f"{container}:{guest_path}", "-"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            assert proc.stdout is not None
            safe_extract_tar_stream(proc.stdout, destination, strip_first_component=strip_root)
            _, stderr = proc.communicate(timeout=timeout)
            if proc.returncode != 0:
                err_txt = stderr.decode("utf-8", errors="replace").strip()
                raise RuntimeError(f"docker cp from {guest_path} failed: {err_txt}")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)


def execute_windows_codeql_container_build(
    settings: WindowsBuildScriptSettings,
    output_root: Path,
) -> WindowsCodeQLBuildResult:
    """Run ``settings`` inside the pinned Windows CodeQL container and stream back outputs."""
    if not settings.enabled:
        raise ValueError("Windows build script is not enabled")
    started = time.monotonic()
    deadline = started + settings.timeout_seconds + 180
    client = _WindowsDockerClient(settings, deadline)
    image_id = client.verify_daemon_and_image()
    payload, bind_mounts = build_container_request_payload(settings)
    request_bytes = (json.dumps(payload, sort_keys=True, indent=2) + "\n").encode("utf-8")
    request_sha = hashlib.sha256(request_bytes).hexdigest()

    container_name = f"appsec-wincodeql-{settings.id}-{uuid4().hex[:12]}"
    track_key = f"{settings.docker_context or settings.docker_host or 'windows'}:{container_name}"
    resources.track_container(track_key)
    container_id: str | None = None

    create_args: list[str] = [
        "create",
        "--pull=never",
        "--platform",
        "windows/amd64",
        "--name",
        container_name,
        "--label",
        f"{_LABEL}={request_sha}",
        f"--isolation={settings.isolation}",
        "--network=none",
        "--storage-opt",
        "size=120G",
        "--restart=no",
    ]
    if settings.cpu_count > 0:
        create_args.append(f"--cpu-count={settings.cpu_count}")
    if settings.memory_limit_gb > 0:
        create_args.append(f"--memory={settings.memory_limit_gb}g")
    for host_src, guest_dst in bind_mounts:
        create_args.extend(["--mount", f"type=bind,source={host_src},target={guest_dst}"])
    create_args.append(image_id)
    create_args.extend(_RUNNER_ARGV)

    try:
        container_id = client.checked(*create_args).decode("ascii").strip()
        if not _SHA_HEX_RE.fullmatch(container_id):
            raise ValueError("Invalid container ID returned by Windows Docker create")
        client.copy_bytes_in(container_id, r"C:\scratch", "request.json", request_bytes)
        client.checked("start", container_id)

        exit_code = -1
        while True:
            state = json.loads(
                client.checked("container", "inspect", "--format", "{{json .State}}", container_id)
            )
            if not state.get("Running"):
                exit_code = int(state.get("ExitCode", -1))
                break
            time.sleep(2.0)

        output_root.mkdir(parents=True, exist_ok=True)
        meta_dir = output_root / "meta"
        client.stream_out(container_id, r"C:\scratch\result.json", meta_dir, strip_root=None)
        result_file = meta_dir / "result.json"
        if not result_file.is_file():
            raise RuntimeError(f"Windows CodeQL container exited {exit_code} without producing result.json")
        result_doc = json.loads(result_file.read_text(encoding="utf-8"))
        if not isinstance(result_doc, Mapping) or result_doc.get("schema") != RESULT_SCHEMA:
            raise ValueError("Windows CodeQL container produced an invalid result.json schema")
        if exit_code != 0 or result_doc.get("status") != "SUCCEEDED":
            err = str(result_doc.get("error") or f"container exited {exit_code}")
            raise RuntimeError(f"Windows CodeQL container build failed: {err}")

        db_dir = output_root / "codeql-db"
        workspace_dir = output_root / "workspace"
        workspace_dir.mkdir(parents=True, exist_ok=True)
        client.stream_out(container_id, r"C:\scratch\codeql-db", db_dir, strip_root="codeql-db")
        raw_artifacts = result_doc.get("artifacts")
        if isinstance(raw_artifacts, list) and raw_artifacts:
            client.stream_out(container_id, r"C:\scratch\artifacts", workspace_dir, strip_root="artifacts")

        yml_path = db_dir / "codeql-database.yml"
        src_zip = db_dir / "src.zip"
        if not yml_path.is_file() or not src_zip.is_file():
            raise RuntimeError("Streamed CodeQL database is missing codeql-database.yml or src.zip")
        if file_sha256(yml_path) != str(result_doc.get("codeql_database_yml_sha256") or ""):
            raise RuntimeError("Streamed codeql-database.yml SHA-256 mismatch")
        if file_sha256(src_zip) != str(result_doc.get("src_zip_sha256") or ""):
            raise RuntimeError("Streamed src.zip SHA-256 mismatch")

        verified_artifacts: list[dict[str, Any]] = []
        for entry in raw_artifacts if isinstance(raw_artifacts, list) else ():
            if not isinstance(entry, Mapping):
                continue
            rel = str(entry.get("relative_path") or "").replace("\\", "/").lstrip("/")
            if not rel or ".." in PurePosixPath(rel).parts:
                raise ValueError(f"Unsafe harvested artifact path: {rel!r}")
            local_file = (workspace_dir / Path(*PurePosixPath(rel).parts)).resolve()
            if workspace_dir.resolve() not in local_file.parents or not local_file.is_file():
                raise RuntimeError(f"Missing streamed artifact file: {rel!r}")
            actual_sha = file_sha256(local_file)
            if actual_sha != str(entry.get("sha256") or ""):
                raise RuntimeError(f"Artifact SHA-256 mismatch for {rel!r}")
            verified_artifacts.append(
                {
                    "relative_path": rel,
                    "size_bytes": local_file.stat().st_size,
                    "sha256": actual_sha,
                }
            )

        return WindowsCodeQLBuildResult(
            build_id=settings.id,
            language=settings.language,
            image_tag=settings.docker_image,
            image_id=image_id,
            codeql_version=str(result_doc.get("codeql_version") or "2.27.0"),
            archived_source_file_count=int(result_doc.get("archived_source_file_count") or 0),
            database_dir=db_dir,
            workspace_dir=workspace_dir,
            artifacts=tuple(verified_artifacts),
            elapsed_seconds=round(time.monotonic() - started, 2),
            raw_result=result_doc,
        )
    finally:
        target_ref = container_id or container_name
        try:
            subprocess.run(
                [*client.prefix, "rm", "--force", "--volumes", target_ref],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
                check=False,
            )
        finally:
            resources.untrack_container(track_key)
