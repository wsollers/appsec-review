"""Execute an operator-declared Windows build script inside the pinned Windows CodeQL container."""
from __future__ import annotations

import base64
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
_WIN_DRIVE_REL_RE = re.compile(r"^([A-Za-z]):[\\/](.+)$")
_SHA_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_ALLOWED_NETWORK_DRIVERS = frozenset({"private", "internal", "null"})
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
class WindowsBindMount:
    source: str
    target: str
    readonly: bool = False

    def as_docker_arg(self) -> str:
        spec = f"type=bind,source={self.source},target={self.target}"
        return f"{spec},readonly" if self.readonly else spec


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
    logs_dir: Path
    artifacts: tuple[dict[str, Any], ...]
    elapsed_seconds: float
    raw_result: Mapping[str, Any]


def _normalize_win_dir(raw: str) -> tuple[str, str, str] | None:
    """Return (DRIVE, normalized_full_win_path, sub_path) for a Windows drive subdirectory."""
    m = _WIN_DRIVE_REL_RE.match(raw)
    if not m:
        return None
    drive = m.group(1).upper()
    if drive == "C":
        raise ValueError(f"Windows container build path must reside on a data drive (D:..Z:), got {raw!r}")
    sub = m.group(2).replace("/", "\\").strip("\\")
    if not sub:
        raise ValueError(f"Windows container build path must be a subdirectory, not drive root: {raw!r}")
    return drive, f"{drive}:\\{sub}", sub


def _is_win_prefix_or_equal(path: str, ancestor: str) -> bool:
    pl = path.lower().rstrip("\\")
    al = ancestor.lower().rstrip("\\")
    return pl == al or pl.startswith(al + "\\")


def compute_windows_drive_mounts(
    settings: WindowsBuildScriptSettings,
) -> tuple[dict[str, str], list[WindowsBindMount], list[dict[str, str]]]:
    """Compute guest subst drive mappings, exact non-widening bind mounts, and staged scripts."""
    rw_candidates: list[str] = [settings.source_root]
    if settings.working_directory != ".":
        rw_candidates.append(settings.working_directory)
    rw_candidates.extend(settings.mount_roots)
    for ad in settings.artifact_directories:
        if _WIN_DRIVE_REL_RE.match(ad):
            rw_candidates.append(ad)

    parsed_rw: list[tuple[str, str, str]] = []
    for raw in rw_candidates:
        norm = _normalize_win_dir(raw)
        if norm is not None:
            parsed_rw.append(norm)

    # Sort shortest-first and deduplicate descendants covered by an already-mounted ancestor,
    # WITHOUT ever widening an explicit subdirectory up to its parent (e.g. D:\Projects)!
    parsed_rw.sort(key=lambda item: len(item[1]))
    accepted_dirs: list[tuple[str, str, str, bool]] = []
    for drive, full_dir, sub_path in parsed_rw:
        if any(_is_win_prefix_or_equal(full_dir, existing[1]) for existing in accepted_dirs):
            continue
        accepted_dirs.append((drive, full_dir, sub_path, False))

    staged_scripts: list[dict[str, str]] = []
    script_norm = _normalize_win_dir(settings.script)
    if script_norm is not None:
        s_drive, s_full, s_sub = script_norm
        covered = any(_is_win_prefix_or_equal(s_full, existing[1]) for existing in accepted_dirs)
        if not covered:
            guest_drive_root = f"C:\\mounts\\drive_{s_drive.lower()}"
            if settings.script_content:
                staged_scripts.append(
                    {
                        "guest_path": f"{guest_drive_root}\\{s_sub}",
                        "content_b64": base64.b64encode(settings.script_content.encode("utf-8")).decode("ascii"),
                    }
                )
                # Ensure drive_mappings includes s_drive even if no directory on s_drive was mounted
                if not any(existing[0] == s_drive for existing in accepted_dirs):
                    accepted_dirs.append((s_drive, "", "", True))
            else:
                if "\\" not in s_sub:
                    raise ValueError(
                        f"External script {settings.script!r} sits at drive root; place it in a dedicated subdirectory or set script_content"
                    )
                parent_sub = s_sub.rsplit("\\", 1)[0]
                parent_full = f"{s_drive}:\\{parent_sub}"
                if any(_is_win_prefix_or_equal(existing[1], parent_full) for existing in accepted_dirs if existing[1]):
                    raise ValueError(
                        f"Refusing to widen mount to shared parent directory {parent_full!r} for script {settings.script!r}; "
                        f"move the script into {settings.source_root!r} / a dedicated scripts folder, or set script_content"
                    )
                accepted_dirs.append((s_drive, parent_full, parent_sub, True))

    drive_mappings: dict[str, str] = {}
    bind_mounts: list[WindowsBindMount] = []
    for drive, full_dir, sub_path, readonly in accepted_dirs:
        guest_drive_root = f"C:\\mounts\\drive_{drive.lower()}"
        drive_mappings[drive] = guest_drive_root
        if full_dir:
            bind_mounts.append(
                WindowsBindMount(
                    source=full_dir,
                    target=f"{guest_drive_root}\\{sub_path}",
                    readonly=readonly,
                )
            )

    return drive_mappings, bind_mounts, staged_scripts


def build_container_request_payload(
    settings: WindowsBuildScriptSettings,
) -> tuple[dict[str, Any], list[WindowsBindMount]]:
    drive_mappings, bind_mounts, staged_scripts = compute_windows_drive_mounts(settings)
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
        "staged_scripts": staged_scripts,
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

        net_doc = json.loads(
            self.checked("network", "inspect", "--format", "{{json .}}", self.settings.docker_network)
        )
        net_driver = str(net_doc.get("Driver") or "").lower()
        if net_driver not in _ALLOWED_NETWORK_DRIVERS:
            raise ValueError(
                f"Windows Docker network {self.settings.docker_network!r} uses unsafe driver {net_driver!r}; "
                f"expected one of {sorted(_ALLOWED_NETWORK_DRIVERS)}"
            )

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
        self,
        container: str,
        guest_path: str,
        destination: Path,
        *,
        strip_root: str | None = None,
        cleanup: bool = False,
    ) -> None:
        timeout = self._remaining(cleanup=cleanup)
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


MAX_CONSECUTIVE_INSPECT_FAILURES = 6


def _wait_for_container_exit(
    client: _WindowsDockerClient,
    container_id: str,
    *,
    poll_interval_seconds: float = 5.0,
    max_consecutive_failures: int = MAX_CONSECUTIVE_INSPECT_FAILURES,
) -> int:
    consecutive_failures = 0
    while True:
        safety.check_running()
        try:
            raw_state = client.checked(
                "container", "inspect", "--format", "{{json .State}}", container_id
            )
            state = json.loads(raw_state)
            if not isinstance(state, Mapping):
                raise ValueError("Windows Docker container inspect returned non-mapping State")
            consecutive_failures = 0
        except (RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            consecutive_failures += 1
            if consecutive_failures >= max_consecutive_failures:
                raise RuntimeError(
                    f"Windows Docker container inspect failed {consecutive_failures} consecutive times: {exc}"
                ) from exc
            backoff = min(15.0, poll_interval_seconds * consecutive_failures)
            time.sleep(backoff)
            continue

        if not state.get("Running"):
            return int(state.get("ExitCode", -1))
        time.sleep(poll_interval_seconds)


def _best_effort_stream_out(
    client: _WindowsDockerClient,
    container_id: str,
    guest_path: str,
    destination: Path,
    *,
    strip_root: str | None = None,
) -> None:
    try:
        client.stream_out(container_id, guest_path, destination, strip_root=strip_root, cleanup=True)
    except (RuntimeError, OSError, ValueError, TimeoutError, subprocess.TimeoutExpired):
        pass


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
    verified_build_result: WindowsCodeQLBuildResult | None = None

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
        f"--network={settings.docker_network}",
        "--storage-opt",
        "size=120G",
        "--restart=no",
    ]
    if settings.cpu_count > 0:
        create_args.append(f"--cpu-count={settings.cpu_count}")
    if settings.memory_limit_gb > 0:
        create_args.append(f"--memory={settings.memory_limit_gb}g")
    for bm in bind_mounts:
        create_args.extend(["--mount", bm.as_docker_arg()])
    create_args.append(image_id)
    create_args.extend(_RUNNER_ARGV)

    try:
        container_id = client.checked(*create_args).decode("ascii").strip()
        if not _SHA_HEX_RE.fullmatch(container_id):
            raise ValueError("Invalid container ID returned by Windows Docker create")
        client.copy_bytes_in(container_id, r"C:\scratch", "request.json", request_bytes)
        client.checked("start", container_id)

        exit_code = _wait_for_container_exit(client, container_id)

        output_root.mkdir(parents=True, exist_ok=True)
        meta_dir = output_root / "meta"
        logs_dir = output_root / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        # Always stream logs + progress + result BEFORE checking exit status so failure diagnostics survive docker rm!
        _best_effort_stream_out(client, container_id, r"C:\scratch\logs", logs_dir, strip_root="logs")
        _best_effort_stream_out(client, container_id, r"C:\scratch\progress.json", meta_dir, strip_root=None)
        _best_effort_stream_out(client, container_id, r"C:\scratch\result.json", meta_dir, strip_root=None)

        result_file = meta_dir / "result.json"
        if not result_file.is_file():
            raise RuntimeError(
                f"Windows CodeQL container exited {exit_code} without producing result.json (logs: {logs_dir})"
            )
        result_doc = json.loads(result_file.read_text(encoding="utf-8"))
        if not isinstance(result_doc, Mapping) or result_doc.get("schema") != RESULT_SCHEMA:
            raise ValueError("Windows CodeQL container produced an invalid result.json schema")
        if exit_code != 0 or result_doc.get("status") != "SUCCEEDED":
            err = str(result_doc.get("error") or f"container exited {exit_code}")
            raise RuntimeError(f"Windows CodeQL container build failed (logs: {logs_dir}): {err}")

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

        verified_build_result = WindowsCodeQLBuildResult(
            build_id=settings.id,
            language=settings.language,
            image_tag=settings.docker_image,
            image_id=image_id,
            codeql_version=str(result_doc.get("codeql_version") or "2.27.0"),
            archived_source_file_count=int(result_doc.get("archived_source_file_count") or 0),
            database_dir=db_dir,
            workspace_dir=workspace_dir,
            logs_dir=logs_dir,
            artifacts=tuple(verified_artifacts),
            elapsed_seconds=round(time.monotonic() - started, 2),
            raw_result=result_doc,
        )
        return verified_build_result
    finally:
        target_ref = container_id or container_name
        with safety.cleanup_scope():
            try:
                subprocess.run(
                    [*client.prefix, "rm", "--force", "--volumes", target_ref],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=600,
                    check=False,
                )
                inspected = subprocess.run(
                    [*client.prefix, "container", "inspect", "--format", "{{.Id}}", target_ref],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=60,
                    check=False,
                )
                err_text = inspected.stderr.decode("utf-8", errors="replace").strip()
                confirmed_absent = inspected.returncode != 0 and (
                    "No such container" in err_text or "No such object" in err_text
                )
                if not confirmed_absent:
                    raise RuntimeError(
                        f"Windows CodeQL container absence unconfirmed for {target_ref} "
                        f"(rc={inspected.returncode}, stderr={err_text!r})"
                    )
            except BaseException as exc:
                resources.quarantine_resources("windows_codeql_removal_unconfirmed")
                if verified_build_result is None:
                    raise RuntimeError(
                        f"Windows CodeQL container cleanup unconfirmed: name={container_name} id={container_id or 'unknown'}"
                    ) from exc
            else:
                resources.container_stopped(track_key)
