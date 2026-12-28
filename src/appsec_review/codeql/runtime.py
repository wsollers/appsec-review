from __future__ import annotations

from collections.abc import Mapping, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import time
from typing import Any, Protocol
from uuid import uuid4

from appsec_review.application_paths import application_asset
from appsec_review.codeql import query_runner, source_only_runner
from appsec_review.codeql.sarif_bounds import SarifBoundsError, SarifFormatError
from appsec_review.container_runtime.build_executor import Runner, _run, resolve_host_bind_path
from appsec_review.container_runtime.identity import application_runtime_user
from appsec_review.container_runtime.output_files import output_sha256, write_output, write_output_json
from appsec_review.config.assurance import ComponentReleases
from appsec_review.config.codeql import CodeQLPreinstalledRuntime
from appsec_review.config.native_dagster import native_execution_requested
from appsec_review.storage import platform_file_sha256, atomic_json, bounded_file_lock, canonical_json, file_sha256
from appsec_review.runtime import execution_safety as safety
from appsec_review.signing.core import SignatureVerificationError
from appsec_review.signing.images import ImageSignatureVerifier
from appsec_review.signing.policy import default_image_verifier


IMAGE_SCHEMA = "appsec-review/codeql-derived-image/3"
PREINSTALLED_IMAGE_SCHEMA = "appsec-review/codeql-preinstalled-image/1"
EXECUTION_SCHEMA = "appsec-review/codeql-execution/2"
EXPORT_MANIFEST_SCHEMA = "appsec-review/codeql-graph-export-manifest/1"
EXPORT_MANIFEST_NAME = "export-manifest.json"
COMPILE_CACHE_MOUNT = "/codeql-cache"
ACTIONS = frozenset({"inventory", "database", "query", "export", "compile"})
RUNNER_ASSET = "containers/tools/codeql/codeql_runner.py"
RUNNER_CONTAINER_PATH = "/opt/appsec/codeql_runner.py"


class RuntimeSettings(Protocol):
    source_image_tag: str
    source_image_id: str
    database_timeout_seconds: int
    query_timeout_seconds: int
    inventory_timeout_seconds: int
    output_bytes: int
    threads: int
    ram_mb: int
    preinstalled_runtimes: tuple[CodeQLPreinstalledRuntime, ...]


def action_timeout(settings: RuntimeSettings, action: str) -> int:
    """Per-action timeout; ``export`` uses the typed ``export_timeout_seconds`` setting when the
    configuration provides it and the contract default (GraphSettings) otherwise."""
    if action == "export":
        value = getattr(settings, "export_timeout_seconds", None)
        if value is None:
            from appsec_review.graph.contract import GraphSettings
            value = GraphSettings().export_timeout_seconds
        return int(value)
    if action == "compile":
        return int(getattr(settings, "compile_timeout_seconds", None) or action_timeout(settings, "export"))
    return {"inventory": settings.inventory_timeout_seconds,
            "database": settings.database_timeout_seconds,
            "query": settings.query_timeout_seconds}[action]


EXPORT_BATCH_TIMEOUT_FRACTION = 0.9


def batch_export_timeout_seconds(export_timeout_seconds: int) -> int:
    """Inner batch deadline (90% of outer export timeout) reserving headroom for BQRS salvage and decoding."""
    if (
        isinstance(export_timeout_seconds, bool)
        or not isinstance(export_timeout_seconds, int)
        or export_timeout_seconds < 1
    ):
        raise ValueError("CodeQL export timeout must be a positive integer")
    return max(1, int(export_timeout_seconds * EXPORT_BATCH_TIMEOUT_FRACTION))


def compile_cache_volume(image: "CodeQLImage", run_root: Path) -> str:
    """Compilation cache shared across runs, keyed by declarations rather than supplied payloads.

    CodeQL's compile cache is content addressed by query and library bytes, so packs recompile
    only when the declared CodeQL distribution or runtime user changes (a new volume) or the pack
    bytes change (a new cache entry). The runner release is deliberately not part of the key: the
    runner never contributes to compiled QL. ``run_root`` only scopes native mode, whose cache
    directory lives under the run.
    """
    del run_root
    identity = {"codeql": image.component_release_id,
                "user": application_runtime_user(image.runtime_user)}
    return "appsec-codeql-compile-" + hashlib.sha256(canonical_json(identity)).hexdigest()[:24]


def action_resources(settings: RuntimeSettings, action: str) -> tuple[int, int]:
    if action == "compile":
        return (int(getattr(settings, "compile_threads", settings.threads)),
                int(getattr(settings, "compile_ram_mb", settings.ram_mb)))
    if action == "export":
        return (max(settings.threads, int(getattr(settings, "compile_threads", settings.threads))),
                max(settings.ram_mb, int(getattr(settings, "compile_ram_mb", settings.ram_mb))))
    return settings.threads, settings.ram_mb


_GRADLE_LAUNCHERS = frozenset({"gradle", "gradlew"})


def replay_needs_executable_tmp(scratch: Path, argv: Sequence[str]) -> bool:
    """Return whether a database replay runs Gradle, whose user home is kept under ``/tmp``.

    Gradle, and the Android plugin's AAPT2, extract and run native binaries beneath
    ``GRADLE_USER_HOME``; the accepted build environment places that home on the ``/tmp``
    tmpfs, so those replays need an executable ``/tmp``. An unreadable replay is left to the
    runner, which rejects it.
    """
    if "--replay" not in argv:
        return False
    index = list(argv).index("--replay") + 1
    if index >= len(argv):
        return False
    root = scratch.resolve()
    path = (root / argv[index]).resolve()
    if root not in path.parents:
        return False
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    commands = document.get("commands") if isinstance(document, Mapping) else None
    for command in commands if isinstance(commands, list) else ():
        if not isinstance(command, Mapping):
            continue
        values, environment = command.get("argv"), command.get("environment")
        if (isinstance(values, list) and values and isinstance(values[0], str)
                and PurePosixPath(values[0]).name in _GRADLE_LAUNCHERS):
            return True
        if isinstance(environment, Mapping) and "GRADLE_USER_HOME" in environment:
            return True
    return False


def _stamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass(frozen=True, slots=True)
class CodeQLImage:
    schema: str
    identity: str
    source_image_id: str
    build_image_id: str
    build_image_tag: str
    image_id: str
    image_tag: str
    runtime_user: str
    component_release_id: str | None
    runner_release_id: str | None
    reused: bool
    manifest_path: str
    preparation_receipt: Mapping[str, Any] | None = None
    preinstalled: bool = False
    image_build_performed: bool | None = None
    runner_source: str = "image"
    platform: str = "linux"


@dataclass(frozen=True, slots=True)
class CodeQLExecution:
    schema: str
    action: str
    image_id: str
    image_tag: str
    argv_identity: str
    exit_code: int | None
    timed_out: bool
    started_at: str
    completed_at: str
    duration_ms: int
    stdout_path: str
    stderr_path: str
    stdout_sha256: str
    stderr_sha256: str
    stdout_total_bytes: int
    stderr_total_bytes: int
    stdout_truncated: bool
    stderr_truncated: bool
    stdout_tail_bytes: int
    stderr_tail_bytes: int
    limits: Mapping[str, Any]


def load_asset_lock(repository_root: Path) -> Mapping[str, Any]:
    path = repository_root / "containers" / "tools" / "codeql" / "assets.lock.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    if document.get("schema") != "appsec-review/codeql-assets-lock/2":
        raise ValueError("CodeQL asset lock schema is unsupported")
    return {**document, "path": path.as_posix()}


class CodeQLImageResolver:
    """Select an explicitly declared installed runtime or prepare its bounded offline layer."""

    def __init__(self, *, repository_root: Path, metadata_root: Path, settings: RuntimeSettings,
                 timeout_seconds: int = 1800, output_bytes: int = 8 * 1024 * 1024,
                 runner: Runner | None = None, releases: ComponentReleases | None = None,
                 image_verifier: ImageSignatureVerifier | None = None,
                 run_root: Path | None = None) -> None:
        self.repository_root = repository_root
        self.metadata_root = metadata_root
        self.settings = settings
        self.timeout_seconds = timeout_seconds
        self.output_bytes = output_bytes
        self.runner = runner or _run
        self.releases = releases or ComponentReleases()
        self.run_root = run_root
        # None defers to the process-wide default, resolved at first use rather than construction.
        self._image_verifier = image_verifier

    def _verify(self, image_id: str, reference: str, purpose: str) -> None:
        verifier = self._image_verifier if self._image_verifier is not None else default_image_verifier()
        try:
            verifier.verify(image_id, reference=reference)
        except SignatureVerificationError as error:
            raise SignatureVerificationError(
                f"refusing to use {purpose} {reference} ({image_id}): {error}") from error

    def _inspect(self, reference: str) -> str | None:
        code, stdout, _stderr, timed_out = self.runner(
            ("docker", "image", "inspect", reference, "--format", "{{.Id}}"), 60)
        value = stdout.decode("utf-8", "replace").strip()
        return value if not timed_out and code == 0 and re.fullmatch(r"sha256:[0-9a-f]{64}", value) else None

    def _runner_asset_sha256(self) -> str:
        candidate = self.repository_root / RUNNER_ASSET
        path = candidate if candidate.is_file() else application_asset(RUNNER_ASSET)
        return platform_file_sha256(path)

    def declared_identity(self, *, build_image_id: str, runtime_user: str) -> str:
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", build_image_id):
            raise ValueError("accepted CodeQL environment image id is invalid")
        if not re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*", runtime_user):
            raise ValueError("accepted CodeQL runtime user must be numeric and non-root")
        preinstalled = self._preinstalled(build_image_id=build_image_id, runtime_user=runtime_user)
        identity: dict[str, Any] = {
            "schema": IMAGE_SCHEMA, "source_image_id": self.settings.source_image_id,
            "build_image_id": build_image_id, "runtime_user": runtime_user,
            "component_release_id": self.releases.values.get("codeql"),
            "runner_release_id": self.releases.values.get("codeql_runner"),
        }
        if preinstalled is not None:
            identity.update(schema=PREINSTALLED_IMAGE_SCHEMA, preinstalled=asdict(preinstalled),
                            runtime_user=preinstalled.runtime_user)
        else:
            identity["runner_asset_sha256"] = self._runner_asset_sha256()
        return hashlib.sha256(canonical_json(identity)).hexdigest()

    def _preinstalled(self, *, build_image_id: str, runtime_user: str) -> CodeQLPreinstalledRuntime | None:
        declarations = getattr(self.settings, "preinstalled_runtimes", ())
        if not declarations:
            return None
        effective_user = application_runtime_user(runtime_user)
        for_image = [item for item in declarations if item.build_image_id == build_image_id]
        matches = [item for item in for_image if item.runtime_user == effective_user]
        if not for_image and getattr(self.settings, "preinstalled_undeclared", "fail") == "derive":
            return None
        if len(matches) != 1:
            raise ValueError(
                "CodeQL preinstalled runtime requires one exact environment/user declaration "
                f"(build_image_id={build_image_id}, effective_user={effective_user})")
        selected = matches[0]
        if selected.runner_source == "application" and native_execution_requested():
            raise ValueError("application-supplied CodeQL runner is unsupported with native execution")
        if (selected.source_image_id != self.settings.source_image_id
                or selected.codeql_release_id != self.releases.values.get("codeql")
                or selected.runner_release_id != self.releases.values.get("codeql_runner")):
            raise ValueError("CodeQL preinstalled runtime source or release declaration conflicts with frozen policy")
        return selected

    def resolve(self, *, build_image_tag: str, build_image_id: str, runtime_user: str,
                build_image_derived_from: str | None = None,
                build_image_metadata: Mapping[str, Any] | None = None) -> tuple[CodeQLImage, bytes, bytes]:
        """Resolve the CodeQL runtime once every pinned input image is identity- and signature-verified.

        ``build_image_derived_from`` names the pinned base of a runtime-derived (unsigned) project
        build image, as recorded by ``project_images.derived_base_image_id``; that base's signature
        is required in place of the derived image's.
        """
        from appsec_review.container_runtime.image_builder import (
            bounded_image_preparation, builder_namespace, verify_builder_receipt,
        )
        if build_image_derived_from is not None and (
                not re.fullmatch(r"sha256:[0-9a-f]{64}", build_image_derived_from)
                or build_image_derived_from == build_image_id):
            raise ValueError("CodeQL environment image derived base id is invalid")
        identity = self.declared_identity(build_image_id=build_image_id, runtime_user=runtime_user)
        source_at_tag = self._inspect(self.settings.source_image_tag)
        if source_at_tag != self.settings.source_image_id:
            if self._inspect(self.settings.source_image_id) is None:
                raise RuntimeError("licensed CodeQL source image is unavailable")
            raise ValueError("licensed CodeQL source image tag changed identity")
        effective_build_image_id = build_image_id
        build_at_tag = self._inspect(build_image_tag)
        if build_at_tag != build_image_id:
            if build_image_derived_from is not None and build_image_metadata is not None:
                from appsec_review.container_runtime.project_images import ensure_retained_project_image
                remat_id = ensure_retained_project_image(
                    build_image_metadata,
                    metadata_root=self.metadata_root,
                    run_root=self.run_root,
                    timeout_seconds=self.timeout_seconds,
                    output_bytes=self.output_bytes,
                    runner=self.runner,
                    image_verifier=self._image_verifier,
                )
                if remat_id is not None:
                    effective_build_image_id = remat_id
                    build_at_tag = self._inspect(build_image_tag)
            if build_at_tag != effective_build_image_id:
                if self._inspect(effective_build_image_id) is None:
                    raise RuntimeError("accepted CodeQL environment image is unavailable")
                raise ValueError("accepted CodeQL environment image tag changed identity")
        self._verify(self.settings.source_image_id, self.settings.source_image_tag, "licensed CodeQL source image")
        if build_image_derived_from is not None:
            self._verify(build_image_derived_from, f"base of {build_image_tag}",
                         "CodeQL environment image base")
        elif build_image_id != self.settings.source_image_id:
            self._verify(build_image_id, build_image_tag, "CodeQL environment image")
        preinstalled = self._preinstalled(build_image_id=build_image_id, runtime_user=runtime_user)
        if preinstalled is not None:
            if self._inspect(preinstalled.runtime_image_id) != preinstalled.runtime_image_id:
                raise ValueError("CodeQL preinstalled runtime image is missing or differs from its immutable ID")
            self._verify(preinstalled.runtime_image_id, f"preinstalled runtime for {build_image_tag}",
                         "CodeQL preinstalled runtime image")
            manifest_path = self.metadata_root / "codeql-preinstalled-images" / f"{identity}.json"
            image = CodeQLImage(
                PREINSTALLED_IMAGE_SCHEMA, identity, self.settings.source_image_id, build_image_id,
                build_image_tag, preinstalled.runtime_image_id, preinstalled.runtime_image_id,
                preinstalled.runtime_user, preinstalled.codeql_release_id, preinstalled.runner_release_id,
                False, manifest_path.relative_to(self.metadata_root).as_posix(),
                preinstalled=True, image_build_performed=False, runner_source=preinstalled.runner_source)
            atomic_json(manifest_path, asdict(image))
            return image, b"", b""
        tool_root = self.repository_root / "containers" / "tools" / "codeql"
        dockerfile = tool_root / ("Dockerfile.source" if build_image_id == self.settings.source_image_id
                                  else "Dockerfile")
        runner_path = tool_root / "codeql_runner.py"
        namespace = builder_namespace()
        image_root = self.metadata_root / "codeql-images"
        root = image_root / namespace / identity if namespace is not None else image_root / identity
        manifest_path = root / "manifest.json"
        image_tag = f"appsec-review-codeql:{namespace[:12] + identity[:12] if namespace else identity[:24]}"
        root.mkdir(parents=True, exist_ok=True)
        with bounded_file_lock(root / "build.lock", self.timeout_seconds):
            image_id = self._inspect(image_tag)
            reusable, _reason = self.releases.require("codeql", "codeql_runner")
            if reusable and manifest_path.is_file() and image_id is not None:
                value = json.loads(manifest_path.read_text(encoding="utf-8"))
                if (value.get("schema") == IMAGE_SCHEMA and value.get("identity") == identity and
                        value.get("image_id") == image_id):
                    if namespace is not None:
                        verify_builder_receipt(value["preparation_receipt"], identity=identity, tag=image_tag,
                                               image_id=image_id)
                    from appsec_review.container_runtime.derived_images import record_run_derived_image
                    prefix = namespace[:12] if namespace else ""
                    record_run_derived_image(
                        self.run_root,
                        kind="codeql",
                        tag=image_tag,
                        image_id=image_id,
                        base_image_id=self.settings.source_image_id,
                        protected_image_ids=(
                            (self.settings.source_image_id,)
                            if str(build_image_tag).startswith("appsec-review-project-")
                            else (self.settings.source_image_id, build_image_id)
                        ),
                        helper_tags=(
                            f"appsec-review-codeql-source:{prefix}{self.settings.source_image_id[7:31]}",
                            f"appsec-review-codeql-base:{prefix}{effective_build_image_id[7:31]}",
                        ) if namespace is None else (),
                    )
                    return CodeQLImage(**{**value, "reused": True, "image_build_performed": False}), b"", b""
            from appsec_review.runtime.resources import require_bounded_image_builder
            require_bounded_image_builder()
            with bounded_image_preparation(identity=identity, tag=image_tag,
                                           timeout_seconds=self.timeout_seconds) as builder:
                context = builder.context if builder is not None else root / "context"
                if builder is None and context.exists():
                    shutil.rmtree(context)
                context.mkdir(parents=True, exist_ok=builder is not None)
                shutil.copyfile(dockerfile, context / "Dockerfile")
                shutil.copyfile(runner_path, context / "codeql_runner.py")
                prefix = namespace[:12] if namespace else ""
                source_tag = f"appsec-review-codeql-source:{prefix}{self.settings.source_image_id[7:31]}"
                base_tag = f"appsec-review-codeql-base:{prefix}{effective_build_image_id[7:31]}"
                arguments = {"CODEQL_SOURCE_IMAGE": source_tag, "RUNTIME_USER": runtime_user}
                if effective_build_image_id != self.settings.source_image_id:
                    arguments["BUILD_IMAGE"] = base_tag
                images = {source_tag: self.settings.source_image_id, base_tag: effective_build_image_id}
                if builder is not None:
                    code, stdout, stderr, timed_out = builder.build(
                        network="none", build_args=arguments, image_inputs=images)
                else:
                    for tag, image in images.items():
                        code, _stdout, stderr, timed_out = self.runner(("docker", "image", "tag", image, tag), 60)
                        if timed_out or code != 0:
                            raise RuntimeError("could not bind an immutable CodeQL image input: " +
                                               stderr[:4096].decode("utf-8", "replace"))
                    command_values = [
                        "docker", "buildx", "build", "--load", "--pull=false", "--network", "none",
                        "--tag", image_tag,
                    ]
                    for name, value in arguments.items():
                        command_values.extend(("--build-arg", f"{name}={value}"))
                    command_values.extend(("--file", str((context / "Dockerfile").resolve()), str(context.resolve())))
                    with bounded_file_lock(self.metadata_root / "codeql-images" / "docker-build.lock",
                                           self.timeout_seconds):
                        code, stdout, stderr, timed_out = self.runner(tuple(command_values), self.timeout_seconds)
            if timed_out or code != 0:
                detail = stderr[:self.output_bytes].decode("utf-8", "replace")
                raise RuntimeError("CodeQL derived image build timed out" if timed_out else
                                   f"CodeQL derived image build exited {code}: {detail}")
            image_id = self._inspect(image_tag)
            if image_id is None:
                raise RuntimeError("CodeQL derived image is unavailable after build")
            if builder is not None and image_id != builder.output_image_id:
                raise ValueError("bounded builder output image differs from local image binding")
            value = asdict(CodeQLImage(
                IMAGE_SCHEMA, identity, self.settings.source_image_id, build_image_id,
                build_image_tag, image_id, image_tag, runtime_user, self.releases.values.get("codeql"),
                self.releases.values.get("codeql_runner"), False,
                manifest_path.relative_to(self.metadata_root).as_posix(),
                builder.receipt() if builder is not None else None,
                image_build_performed=True,
            ))
            atomic_json(manifest_path, value)
            from appsec_review.container_runtime.derived_images import record_run_derived_image
            record_run_derived_image(
                self.run_root,
                kind="codeql",
                tag=image_tag,
                image_id=image_id,
                base_image_id=self.settings.source_image_id,
                protected_image_ids=(
                    (self.settings.source_image_id,)
                    if str(build_image_tag).startswith("appsec-review-project-")
                    else (self.settings.source_image_id, build_image_id)
                ),
                helper_tags=(source_tag, base_tag) if builder is None else (),
            )
            return CodeQLImage(**value), stdout[:self.output_bytes], stderr[:self.output_bytes]


def _bounded_stream(root: Path, relative: str, value: bytes, limit: int) -> tuple[str, int, bool, int]:
    truncated = len(value) > limit
    if not truncated:
        captured, tail_bytes = value, 0
    else:
        head = limit // 2
        tail_bytes = limit - head
        captured = value[:head] + value[-tail_bytes:]
    write_output(root, relative, captured)
    return output_sha256(captured), len(value), truncated, tail_bytes


class CodeQLExecutor:
    def __init__(self, *, image: CodeQLImage, run_root: Path, settings: RuntimeSettings,
                 runner: Runner | None = None) -> None:
        self.image = image
        self.run_root = run_root.resolve()
        self.settings = settings
        self.runner = runner or _run

    def _native_directory(self, relative: str) -> Path:
        from appsec_review.container_runtime.buildkit_worker import private_path
        from appsec_review.storage.shared import safe_path

        path = safe_path(self.run_root, relative)
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        private_path(path)
        return path

    @contextmanager
    def _container(self, name: str):
        from appsec_review.runtime.resources import tracked_container
        with tracked_container(name, self.runner, label="CodeQL"):
            yield

    def _initialize_volume(self, volume: str, mount: str, runtime_user: str) -> None:
        name = f"appsec-review-codeql-init-{uuid4().hex}"
        command = ("docker", "run", "--rm", "--name", name, "--network", "none",
                   "--read-only", "--user", "0:0", "--cap-drop", "ALL",
                   "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE",
                   "--security-opt", "no-new-privileges", "--cpus", "1", "--memory", "128m",
                   "--pids-limit", "64", "--mount", f"type=volume,src={volume},dst={mount}",
                   "--entrypoint", "chown", self.image.image_id, runtime_user, mount)
        with self._container(name):
            result = self.runner(command, 60)
        if result[3] or result[0] != 0:
            raise RuntimeError(f"CodeQL volume initialization failed: {volume}")

    def _compile_cache(self, runtime_user: str) -> str | None:
        if not self.image.component_release_id or not self.image.runner_release_id:
            return None
        volume = compile_cache_volume(self.image, self.run_root)
        if native_execution_requested():
            return str(self._native_directory(f"data/codeql/native-compile-cache/{volume}"))
        root = self.run_root / "data" / "codeql" / "cache-initialization"
        marker = root / f"{volume}.json"
        with bounded_file_lock(root / f"{volume}.lock", 60):
            created = self.runner(("docker", "volume", "create",
                                   "--label", "appsec-review=codeql-compile-cache", volume), 60)
            if created[3] or created[0] != 0:
                raise RuntimeError("CodeQL compile-cache volume could not be created")
            inspected = self.runner(("docker", "volume", "inspect", volume,
                                     "--format", "{{.CreatedAt}}"), 60)
            if inspected[3] or inspected[0] != 0 or not inspected[1].strip():
                raise RuntimeError("CodeQL compile-cache volume identity is unavailable")
            identity = {"schema": "appsec-review/codeql-cache-initialization/1",
                        "volume": volume, "created_at": inspected[1].decode().strip(),
                        "runtime_user": runtime_user}
            if marker.exists() and json.loads(marker.read_text(encoding="utf-8")) == identity:
                return volume
            self._initialize_volume(volume, COMPILE_CACHE_MOUNT, runtime_user)
            atomic_json(marker, identity)
        return volume

    def execute(self, action: str, argv: Sequence[str], *, scratch_root: Path,
                database_source: Path | None = None, failure_is_gap: bool = False) -> CodeQLExecution:
        """Run one action in its container.

        ``failure_is_gap`` says the caller reports a timeout or a failing exit code as a named gap, so
        neither stops the review. Container, volume and identity faults stop it either way.
        """
        if action not in ACTIONS or any(
                not isinstance(value, str) or "\0" in value for value in argv):
            raise ValueError("CodeQL execution request is invalid")
        scratch = scratch_root.resolve()
        if scratch != self.run_root and self.run_root not in scratch.parents:
            raise ValueError("CodeQL scratch must be run-owned")
        if self.image.platform == "windows":
            from .windows_runtime import execute_windows
            try:
                return execute_windows(self, action, argv, scratch=scratch, database_source=database_source,
                                       failure_is_gap=failure_is_gap)
            finally:
                _close_write_window(scratch)
        from appsec_review.runtime.resources import reserve_execution
        threads, ram_mb = action_resources(self.settings, action)
        with reserve_execution(cpu=str(threads), memory=f"{ram_mb + 1024}m",
                               action=f"codeql.{action}", timeout_seconds=action_timeout(self.settings, action)):
            try:
                return self._execute(action, argv, scratch=scratch, database_source=database_source,
                                     failure_is_gap=failure_is_gap)
            finally:
                _close_write_window(scratch)

    def _stage_readonly_database_mounts(
        self,
        database_source: Path,
        scratch: Path,
        database_arg: str,
        *,
        native: bool,
        container_uid: int,
    ) -> list[str]:
        """Stage a lightweight scratch wrapper over an immutable CodeQL database clump without copying heavy relations/src.zip."""
        resolved_src = database_source.resolve()
        if self.run_root not in resolved_src.parents or not resolved_src.is_dir():
            raise ValueError("CodeQL database_source must be a run-owned directory")
        rel_db = PurePosixPath(database_arg)
        if rel_db.is_absolute() or not rel_db.parts or any(p in {"", ".", ".."} for p in rel_db.parts):
            raise ValueError("CodeQL database path is invalid")

        target_db = scratch / Path(*rel_db.parts)
        if target_db.is_symlink():
            target_db.unlink()
        elif target_db.exists():
            shutil.rmtree(target_db)
        target_db.mkdir(parents=True, exist_ok=True)

        if native:
            extra_mounts: list[str] = []
            ro_base: Path | PurePosixPath = resolved_src
        else:
            host_db_src = resolve_host_bind_path(resolved_src, self.runner)
            extra_mounts = [
                "--mount",
                f"type=bind,src={host_db_src},dst=/ro-database,readonly",
            ]
            ro_base = PurePosixPath("/ro-database")

        created_dirs: list[Path] = [target_db]
        created_files: list[Path] = []
        top_writable_dirs = ("log", "diagnostic", "results", "working", "temp")
        for top_dir in top_writable_dirs:
            dpath = target_db / top_dir
            dpath.mkdir(parents=True, exist_ok=True)
            created_dirs.append(dpath)

        def _copy_writable_subtree(src_dir: Path, dst_dir: Path) -> None:
            dst_dir.mkdir(parents=True, exist_ok=True)
            created_dirs.append(dst_dir)
            if not src_dir.exists():
                return
            if src_dir.is_symlink():
                raise ValueError("CodeQL database contains an unsupported symlink")
            for root_str, dirnames, filenames in os.walk(src_dir, topdown=True, followlinks=False):
                root_p = Path(root_str)
                rel_p = root_p.relative_to(src_dir)
                cur_dst = dst_dir / rel_p if rel_p != Path(".") else dst_dir
                if cur_dst != dst_dir:
                    cur_dst.mkdir(parents=True, exist_ok=True)
                    created_dirs.append(cur_dst)
                for dname in sorted(dirnames):
                    if (root_p / dname).is_symlink():
                        raise ValueError("CodeQL database contains an unsupported symlink")
                for fname in sorted(filenames):
                    sfile = root_p / fname
                    if sfile.is_symlink():
                        raise ValueError("CodeQL database contains an unsupported symlink")
                    dfile = cur_dst / fname
                    shutil.copyfile(sfile, dfile)
                    created_files.append(dfile)

        for item in sorted(resolved_src.iterdir()):
            if item.is_symlink():
                raise ValueError("CodeQL database contains an unsupported symlink")
            if item.name in top_writable_dirs or item.name == ".lock":
                continue
            if item.is_file():
                if item.name != "src.zip" and item.stat().st_size <= 1024 * 1024:
                    dst_meta = target_db / item.name
                    shutil.copyfile(item, dst_meta)
                    created_files.append(dst_meta)
                else:
                    os.symlink(str(ro_base / item.name), target_db / item.name)
            elif item.is_dir() and item.name.startswith("db-"):
                db_dst = target_db / item.name
                default_dst = db_dst / "default"
                default_dst.mkdir(parents=True, exist_ok=True)
                created_dirs.extend((db_dst, default_dst))
                for db_item in sorted(item.iterdir()):
                    if db_item.is_symlink():
                        raise ValueError("CodeQL database contains an unsupported symlink")
                    if db_item.name == "default":
                        continue
                    if db_item.is_file() and db_item.stat().st_size <= 1024 * 1024:
                        copied = db_dst / db_item.name
                        shutil.copyfile(db_item, copied)
                        created_files.append(copied)
                    else:
                        os.symlink(str(ro_base / item.name / db_item.name), db_dst / db_item.name)
                default_src = item / "default"
                default_writable_empty = ("cache", "results", "working", "temp")
                default_writable_copied = ("pools", "strings")
                for wname in default_writable_empty:
                    wdir = default_dst / wname
                    wdir.mkdir(parents=True, exist_ok=True)
                    created_dirs.append(wdir)
                for cname in default_writable_copied:
                    _copy_writable_subtree(default_src / cname, default_dst / cname)
                if default_src.is_dir():
                    if default_src.is_symlink():
                        raise ValueError("CodeQL database contains an unsupported symlink")
                    skip_names = {*default_writable_empty, *default_writable_copied}
                    for child in sorted(default_src.iterdir()):
                        if child.name in skip_names:
                            continue
                        if child.is_symlink():
                            raise ValueError("CodeQL database contains an unsupported symlink")
                        os.symlink(
                            str(ro_base / item.name / "default" / child.name),
                            default_dst / child.name,
                        )
            elif item.is_dir():
                os.symlink(str(ro_base / item.name), target_db / item.name)

        dir_mode = 0o700 if native else 0o777
        file_mode = 0o600 if native else 0o666
        for path in created_dirs:
            if path.is_symlink():
                continue
            try:
                path.chmod(dir_mode)
            except PermissionError:
                if path.stat().st_uid != container_uid:
                    raise
        for path in created_files:
            if path.is_symlink():
                continue
            try:
                path.chmod(file_mode)
            except PermissionError:
                if path.stat().st_uid != container_uid:
                    raise
        return extra_mounts

    def _execute(self, action: str, argv: Sequence[str], *, scratch: Path,
                 database_source: Path | None = None, failure_is_gap: bool = False) -> CodeQLExecution:
        scratch.mkdir(parents=True, exist_ok=True)
        native = native_execution_requested()
        runtime_user = application_runtime_user(self.image.runtime_user)
        if self.image.preinstalled and runtime_user != self.image.runtime_user:
            raise ValueError("CodeQL preinstalled runtime user changed before execution")
        if self.image.preinstalled:
            if self.image.component_release_id is None or self.image.runner_release_id is None:
                raise ValueError("CodeQL preinstalled runtime is missing declared releases")
            declaration = CodeQLPreinstalledRuntime(
                self.image.source_image_id, self.image.build_image_id, self.image.image_id,
                self.image.runtime_user, self.image.component_release_id, self.image.runner_release_id,
                self.image.runner_source)
            if declaration not in getattr(self.settings, "preinstalled_runtimes", ()):
                raise ValueError("CodeQL preinstalled runtime declaration changed before execution")
        runner_mount = None
        if self.image.runner_source == "application":
            if not self.image.preinstalled or native:
                raise ValueError("application-supplied CodeQL runner requires ordinary preinstalled execution")
            runner_path = application_asset(RUNNER_ASSET)
            if (runner_path.is_symlink() or not runner_path.is_file()
                    or not runner_path.resolve().is_relative_to(runner_path.parents[3].resolve())):
                raise ValueError("application-supplied CodeQL runner must remain in the trusted application root")
            runner_mount = resolve_host_bind_path(runner_path, self.runner)
        elif self.image.runner_source != "image":
            raise ValueError("CodeQL runtime runner source is invalid")
        container_uid = int(runtime_user.split(":", 1)[0])
        # Query and graph export may run concurrently for one scope. Export owns only its staged
        # ``export`` tree plus the scope root used to create ``exports``; traversing sibling query
        # scratch here races query cleanup and can turn a valid producer run into a host EIO.
        access_root = scratch / "export" if action in {"export", "compile"} else scratch
        access_paths = ((scratch, access_root, *access_root.rglob("*"))
                        if access_root != scratch and access_root.exists()
                        else (scratch,) if access_root != scratch
                        else (scratch, *scratch.rglob("*")))
        for path in access_paths:
            if path.is_symlink():
                continue
            mode = path.stat().st_mode
            try:
                permissions = (0o700 if path.is_dir() else 0o600) if native else (
                    0o007 if path.is_dir() else 0o006)
                path.chmod(((mode & ~0o022) if native else mode) | permissions)
            except PermissionError:
                # Outputs from an earlier CodeQL action share the application UID and remain
                # accessible to the next action; unrelated ownership is an integrity error.
                if path.stat().st_uid != container_uid:
                    raise
        # Every container below runs by image id, so the id must exist; the human tag may legitimately
        # move when another process rebuilds the same identity on the shared daemon.
        inspected = self.runner(("docker", "image", "inspect", self.image.image_id,
                                 "--format", "{{.Id}}"), 60)
        if inspected[3] or inspected[0] != 0 or inspected[1].decode().strip() != self.image.image_id:
            reason = ("timed out" if inspected[3] else
                      inspected[2][:512].decode("utf-8", "replace").strip() or
                      f"resolved {inspected[1].decode('utf-8', 'replace').strip()}")
            raise ValueError(f"CodeQL runtime image {self.image.image_id} ({self.image.image_tag}) "
                             f"is unavailable: {reason}")
        effective = resolve_host_bind_path(scratch, self.runner)
        timeout = action_timeout(self.settings, action)
        source_only = action == "database" and source_only_runner.is_staged(scratch)
        # Export reads a staged database and pack without network access. Source-only extraction would
        # otherwise contact the package feeds named in the target's own configuration.
        network = "none" if action in {"export", "compile"} or source_only else "bridge"
        executable_tmp = action == "database" and replay_needs_executable_tmp(scratch, argv)
        threads, ram_mb = action_resources(self.settings, action)
        database_name = None
        volume_name = None
        native_database = None
        readonly_db_mounts: list[str] = []
        if database_source is not None:
            if action not in {"query", "export"}:
                raise ValueError("CodeQL database_source is supported only for query and export actions")
            try:
                database_arg = argv[argv.index("--database") + 1]
            except (ValueError, IndexError) as exc:
                raise ValueError("CodeQL database path is required") from exc
            readonly_db_mounts = self._stage_readonly_database_mounts(
                database_source, scratch, database_arg, native=native, container_uid=container_uid
            )
        elif action in {"database", "query"}:
            # CodeQL's pool writes require local Linux filesystem semantics. Keep only the
            # mutable database in a disposable Docker volume; the runner exports its bytes
            # back into the run-owned bind mount for normal hashing and receipts.
            try:
                database_name = argv[argv.index("--database") + 1]
            except (ValueError, IndexError) as exc:
                raise ValueError("CodeQL database path is required") from exc
            if not re.fullmatch(r"[a-z][a-z0-9-]*", database_name):
                raise ValueError("CodeQL database path is invalid")
            if native:
                native_database = self._native_directory(
                    (scratch.relative_to(self.run_root) / f".native-codeql-{uuid4().hex}").as_posix())
            else:
                volume_name = f"appsec-codeql-{uuid4().hex}"
        mounts = ["--mount", f"type=bind,src={effective},dst=/scratch", *readonly_db_mounts]
        if runner_mount is not None:
            mounts.extend(("--mount", f"type=bind,src={runner_mount},dst={RUNNER_CONTAINER_PATH},readonly"))
        staged_database = volume_name is not None or native_database is not None
        if staged_database:
            database_mount = (f"type=bind,src={native_database}" if native_database is not None
                              else f"type=volume,src={volume_name}")
            mounts.extend(("--mount", f"{database_mount},dst=/scratch/{database_name}"))
            if action == "query":
                mounts.extend(("--mount", f"type=bind,src={effective},dst=/source,readonly"))
        staged_query = action == "query" and query_runner.is_staged(scratch)
        cache_volume = None
        if action in {"query", "export", "compile"}:
            cache_volume = self._compile_cache(runtime_user)
            if cache_volume is not None:
                mounts.extend(("--mount", f"type={'bind' if native else 'volume'},"
                               f"src={cache_volume},dst={COMPILE_CACHE_MOUNT}"))
        container_name = f"appsec-review-codeql-{uuid4().hex}"
        command = [
            "docker", "run", "--rm", "--name", container_name, "--network", network, "--read-only",
            "--user", runtime_user, "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--cpus", str(threads),
            "--memory", f"{ram_mb + 1024}m", "--pids-limit", "2048",
            "--tmpfs", f"/tmp:rw,{'exec' if executable_tmp else 'noexec'},nosuid,size=2g",
            *mounts, "--workdir", "/scratch",
            "--env", "HOME=/tmp/codeql-home", "--env", "LANG=C.UTF-8", "--env", "LC_ALL=C.UTF-8",
            "--env", "TZ=UTC", "--entrypoint", "python3", self.image.image_id,
            *((f"/scratch/{query_runner.STAGED_DIRECTORY}/{query_runner.STAGED_NAME}",
               *query_runner.limit_arguments(timeout)) if staged_query else
              (f"/scratch/{source_only_runner.STAGED_DIRECTORY}/{source_only_runner.STAGED_NAME}",)
              if source_only else (RUNNER_CONTAINER_PATH,)), action,
            *(("--staged-database",) if staged_database else ()), *argv,
        ]
        started, monotonic = _stamp(), time.monotonic()
        from appsec_review.runtime.resources import quarantine_resources
        volume_created = False
        container_removed = False
        logs = f"executions/{action}"
        try:
            if volume_name is not None:
                created = self.runner(("docker", "volume", "create",
                    "--label", "appsec-review=codeql-scratch", volume_name), 60)
                if created[3] or created[0] != 0:
                    raise RuntimeError("CodeQL temporary database volume could not be created")
                volume_created = True
                self._initialize_volume(volume_name, f"/scratch/{database_name}", runtime_user)
            with self._container(container_name):
                code, stdout, stderr, timed_out = self.runner(command, timeout)
                if safety.active():
                    _bounded_stream(scratch, f"{logs}/stdout.bin", stdout, self.settings.output_bytes)
                    _bounded_stream(scratch, f"{logs}/stderr.bin", stderr, self.settings.output_bytes)
                    write_output_json(scratch, f"{logs}/partial-receipt.json", {
                        "schema": EXECUTION_SCHEMA, "action": action, "image_id": self.image.image_id,
                        "started_at": started, "completed_at": _stamp(),
                        "duration_ms": max(0, int((time.monotonic() - monotonic) * 1000)),
                        "exit_code": code, "timed_out": timed_out, "cleanup": "PENDING",
                        "container": container_name, "volume": volume_name})
                    # 125 is Docker's own failure to start the container as asked, so it is never a gap.
                    if (timed_out or code != 0) and (not failure_is_gap or code == 125):
                        safety.latch(f"CodeQL {action} failed; evidence: {scratch / logs}", action=f"codeql.{action}")
            container_removed = True
        finally:
            if native_database is not None and container_removed:
                shutil.rmtree(native_database)
            if volume_created:
                if safety.active() and not container_removed:
                    quarantine_resources("codeql_container_removal_unconfirmed")
                    raise safety.ReviewStopped("CodeQL volume retained until container removal is confirmed")
                with safety.cleanup_scope():
                    removed = self.runner(("docker", "volume", "rm", volume_name), 60)
                if removed[3] or removed[0] != 0:
                    quarantine_resources("codeql_volume_cleanup_failed")
                    raise RuntimeError("CodeQL temporary database volume could not be removed")
        safety.check_running()
        if action == "database" and not timed_out and code == 0:
            exported = scratch / "database-export"
            database = scratch / str(database_name)
            if (not exported.is_dir() or exported.is_symlink() or
                    database.is_symlink() or database.is_file() or
                    database.is_dir() and any(database.iterdir())):
                raise RuntimeError("CodeQL temporary database export is incomplete")
            if database.is_dir():
                database.rmdir()
            exported.rename(database)
        duration_ms, completed = max(0, int((time.monotonic() - monotonic) * 1000)), _stamp()
        stdout_sha, stdout_total, stdout_truncated, stdout_tail = _bounded_stream(
            scratch, f"{logs}/stdout.bin", stdout, self.settings.output_bytes)
        stderr_sha, stderr_total, stderr_truncated, stderr_tail = _bounded_stream(
            scratch, f"{logs}/stderr.bin", stderr, self.settings.output_bytes)
        log_root = (scratch / logs).relative_to(self.run_root)
        result = CodeQLExecution(
            EXECUTION_SCHEMA, action, self.image.image_id, self.image.image_tag,
            hashlib.sha256(canonical_json(list(argv))).hexdigest(), code, timed_out,
            started, completed, duration_ms, (log_root / "stdout.bin").as_posix(),
            (log_root / "stderr.bin").as_posix(), stdout_sha, stderr_sha,
            stdout_total, stderr_total, stdout_truncated, stderr_truncated, stdout_tail, stderr_tail,
            {"network": network, "root_filesystem": "read-only", "user": runtime_user,
             "tmp_executable": executable_tmp,
             "cap_drop": ["ALL"], "no_new_privileges": True, "threads": threads,
             "ram_mb": ram_mb, "timeout_seconds": timeout,
             **({"batch_timeout_seconds": batch_export_timeout_seconds(timeout)} if action == "export" else {}),
             **(query_runner.limit_record(timeout) if staged_query else {}),
             "runner_source": self.image.runner_source, "runner_release_id": self.image.runner_release_id,
             "output_bytes": self.settings.output_bytes, "capture_mode": "head-tail",
             "database_storage": ("readonly-clump-bind" if database_source is not None else
                                  "disposable-native-bind" if native_database is not None else
                                  "disposable-docker-volume" if volume_name else "run-bind"),
             "compile_cache": ("run-private-native-bind" if native and cache_volume else
                               "persistent-docker-volume" if cache_volume else "none"),
             "compile_cache_reason": ("declared_release" if cache_volume else
                                      "missing_release" if action in {"query", "export", "compile"}
                                      else "not_applicable")},
        )
        write_output_json(scratch, f"{logs}/receipt.json", asdict(result))
        return result


def _close_write_window(root: Path) -> None:
    """Remove the world-write bit from ``root`` and everything under it, tolerating concurrent cleanup."""

    def clear(path: str) -> None:
        try:
            info = os.lstat(path)
            if not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o002:
                os.chmod(path, info.st_mode & ~0o002)
        except OSError:
            pass  # gone, or not ours to change; the permission audit reports what remains

    clear(str(root))
    for current, directories, files in os.walk(root, onerror=lambda _error: None):
        for name in (*directories, *files):
            clear(os.path.join(current, name))


def load_sarif(path: Path, *, bytes_limit: int, result_limit: int) -> Mapping[str, Any]:
    if not path.is_file() or path.is_symlink():
        raise ValueError("CodeQL SARIF is missing or linked")
    size = path.stat().st_size
    if size > bytes_limit:
        raise SarifBoundsError(f"CodeQL SARIF has {size} bytes, over the limit of {bytes_limit}")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except RecursionError as exc:
        raise SarifFormatError("CodeQL SARIF is nested too deeply") from exc
    if (not isinstance(document, Mapping) or document.get("version") != "2.1.0"
            or not isinstance(document.get("runs"), list)):
        raise SarifFormatError("CodeQL SARIF contract is unsupported")
    count = 0
    for run in document["runs"]:
        if not isinstance(run, Mapping) or not isinstance(run.get("results", []), list):
            raise SarifFormatError("CodeQL SARIF run is invalid")
        count += len(run.get("results", []))
    if count > result_limit:
        raise SarifBoundsError(f"CodeQL SARIF has {count} results, over the limit of {result_limit}")
    return document


class GraphExportIntegrityError(ValueError):
    """A raw graph export directory differs from its manifest."""


class GraphExportFormatError(ValueError):
    """A graph export has the bytes its manifest lists, but they break the export contract."""


def graph_export_arguments(*, database: str, pack: str, columns: str, asset_lock: str, language: str,
                           output_dir: str, scope_file: str, seeds_file: str, row_limit: int,
                           max_bytes: int, threads: int, ram_mb: int,
                           batch_timeout_seconds: int | None = None,
                           export_timeout_seconds: int | None = None,
                           max_functions: int | None = None) -> tuple[str, ...]:
    """Runner argv for the ``export`` action; every path is relative to the execution scratch.

    ``max_functions`` lets the staged batch runner lower a seeded export's depth when the
    configured one reaches more functions than that.

    ``scope_file`` (``<mode>,<depth>``) and ``seeds_file`` (``<path>,<start_line>,<end_line>`` rows)
    are staged CSV files the runner binds to the pack's external predicates
    (docs/architecture/seeded-codeql-neighborhoods.md section 5).
    """
    for value in (database, pack, columns, asset_lock, output_dir, scope_file, seeds_file):
        logical = PurePosixPath(value)
        if not logical.parts or logical.is_absolute() or ".." in logical.parts:
            raise ValueError("CodeQL export path must be scratch-relative")
    for value in (row_limit, max_bytes, threads, ram_mb):
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError("CodeQL export bounds must be positive integers")
    extra: list[str] = []
    if max_functions is not None:
        if isinstance(max_functions, bool) or not isinstance(max_functions, int) or max_functions < 1:
            raise ValueError("CodeQL export function limit must be a positive integer")
        extra.extend(("--max-functions", str(max_functions)))
    for flag, optional_val in (
        ("--batch-timeout-seconds", batch_timeout_seconds),
        ("--export-timeout-seconds", export_timeout_seconds),
    ):
        if optional_val is not None:
            if isinstance(optional_val, bool) or not isinstance(optional_val, int) or optional_val < 1:
                raise ValueError("CodeQL export timeout bounds must be positive integers")
            extra.extend((flag, str(optional_val)))
    if (
        batch_timeout_seconds is not None
        and export_timeout_seconds is not None
        and batch_timeout_seconds > export_timeout_seconds
    ):
        raise ValueError("CodeQL inner batch timeout cannot exceed outer export timeout")
    return ("--database", database, "--pack", pack, "--columns", columns, "--asset-lock", asset_lock,
            "--language", language, "--output-dir", output_dir, "--scope-file", scope_file,
            "--seeds-file", seeds_file, "--row-limit", str(row_limit),
            "--max-bytes", str(max_bytes), "--threads", str(threads), "--ram", str(ram_mb), *extra)


def graph_compile_arguments(*, pack: str, columns: str, asset_lock: str, language: str,
                            threads: int, ram_mb: int) -> tuple[str, ...]:
    """Runner argv for the ``compile`` action, which warms the persistent query compile cache."""
    for value in (pack, columns, asset_lock):
        logical = PurePosixPath(value)
        if not logical.parts or logical.is_absolute() or ".." in logical.parts:
            raise ValueError("CodeQL compile path must be scratch-relative")
    for value in (threads, ram_mb):
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError("CodeQL compile bounds must be positive integers")
    return ("--pack", pack, "--columns", columns, "--asset-lock", asset_lock, "--language", language,
            "--threads", str(threads), "--ram", str(ram_mb))


def load_graph_exports(root: Path, *, bytes_limit: int) -> dict[str, Mapping[str, Any]]:
    """Verify a raw graph export directory against its manifest; return the exports by query id.

    Every file must be listed with its byte size and SHA-256, no other file may exist, the total
    must stay within ``bytes_limit``, and every object must satisfy the shared export contract
    and agree with its manifest row.
    """
    from appsec_review.graph.contract import EXPORT_SCHEMA, GraphContractError, validate_export

    manifest_path = root / EXPORT_MANIFEST_NAME
    if (not root.is_dir() or root.is_symlink() or not manifest_path.is_file() or
            manifest_path.is_symlink()):
        raise GraphExportIntegrityError("graph export directory or manifest is missing")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, Mapping):
        raise GraphExportIntegrityError("graph export manifest is unsupported")
    exports = manifest.get("exports")
    if (manifest.get("schema") != EXPORT_MANIFEST_SCHEMA or manifest.get("export_schema") != EXPORT_SCHEMA
            or not isinstance(exports, list) or not exports):
        raise GraphExportIntegrityError("graph export manifest is unsupported")
    query_ids = [item.get("query_id") for item in exports if isinstance(item, Mapping)]
    if (len(query_ids) != len(exports) or not all(isinstance(value, str) and value for value in query_ids)
            or query_ids != sorted(set(query_ids))):
        raise GraphExportIntegrityError("graph export manifest rows are invalid")
    expected = {EXPORT_MANIFEST_NAME, *(f"{query_id}.json" for query_id in query_ids)}
    if {path.name for path in root.iterdir()} != expected:
        raise GraphExportIntegrityError("graph export directory holds unlisted or missing files")
    documents: dict[str, Mapping[str, Any]] = {}
    total = 0
    for item in exports:
        path = root / f"{item['query_id']}.json"
        if item.get("path") != path.name or not path.is_file() or path.is_symlink():
            raise GraphExportIntegrityError(f"graph export {item['query_id']} file is invalid")
        size = path.stat().st_size
        total += size
        if size != item.get("bytes") or total > bytes_limit:
            raise GraphExportIntegrityError(f"graph export {item['query_id']} size differs or exceeds its bound")
        if file_sha256(path) != item.get("sha256"):
            raise GraphExportIntegrityError(f"graph export {item['query_id']} hash differs from its manifest")
        document = json.loads(path.read_text(encoding="utf-8"))
        try:
            validate_export(document)
        except GraphContractError as error:
            raise GraphExportFormatError(f"graph export {item['query_id']}: {error}") from error
        if (document["query_id"] != item["query_id"] or document["row_count"] != item.get("row_count") or
                document["truncated"] != item.get("truncated") or
                len(document["rows"]) != item.get("exported_rows") or
                document["bqrs_sha256"] != item.get("bqrs_sha256")):
            raise GraphExportIntegrityError(f"graph export {item['query_id']} differs from its manifest row")
        documents[item["query_id"]] = document
    return documents
