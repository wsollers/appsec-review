"""Receipt-bound compiler-image execution with an approved offline LLVM compatibility image."""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from datetime import datetime
import hashlib
import math
from pathlib import Path
import re
import threading
import time
from typing import TYPE_CHECKING, Any

from appsec_review.config.assurance import ComponentReleases
from appsec_review.config.host_pins import load_host_pins
from appsec_review.container_runtime.catalog import ContainerCatalog, load_catalog
from appsec_review.container_runtime.executor import (
    ContainerExecutor, ExecutionRequest, ExecutionResult, ImageUnavailableError, Mount,
)
from appsec_review.debug_symbols._reader_binary import ReaderFailure
from appsec_review.debug_symbols._container_export import ARGUMENTS, MAX_PDB_RECORDS, PDB_READER
from appsec_review.debug_symbols.contract import SymbolIntegrityError
from appsec_review.jobs.artifacts import DEBUG_READER_EXECUTIONS
from appsec_review.jobs.job_review_intake.job import resolved_configuration
from appsec_review.storage import atomic_bytes, file_sha256
from appsec_review.storage.shared import safe_path

if TYPE_CHECKING:
    from appsec_review.runtime import UnitContext


_LAUNCHER = Path(__file__).with_name("_container_export.py")
_DRIVER = "/opt/appsec/debug-symbol-export.py"
_TOOL_ID = "tool-native-cpp"
_PROVISION_LOCK = threading.Lock()
_EVENT_LOCK = threading.Lock()
_GAPS = {42: "tool_unavailable", 43: "tool_failed", 44: "tool_timeout",
         45: "output_limit", 46: "export_configuration_invalid", 47: "malformed_input",
         48: "unsupported_pdb_format", 125: "image_incompatible",
         126: "tool_unavailable", 127: "tool_unavailable"}
_COMPATIBLE = {"tool_unavailable", "image_unavailable", "image_incompatible"}


_DETAIL_LINES = 5
_DETAIL_CHARACTERS = 300


def diagnostic_excerpt(raw: bytes) -> str | None:
    """The first lines of a reader's stderr as one short line without control bytes or paths."""
    lines = []
    for line in raw[:16384].decode("utf-8", "replace").splitlines():
        text = " ".join("".join(char if char.isprintable() else " " for char in line).split())
        if text:
            # ";" separates gaps in the coverage records.
            lines.append(re.sub(r"\S*[/\\]\S*", "<path>", text).replace(";", ","))
        if len(lines) == _DETAIL_LINES:
            break
    text = " | ".join(lines)
    return (text if len(text) <= _DETAIL_CHARACTERS else text[:_DETAIL_CHARACTERS] + "...") or None


def _export_values(name: str, arguments: Sequence[str]) -> tuple[str, ...]:
    """Launcher values for an approved request; only the PDB record budget is variable."""
    values = tuple(arguments)
    if name == PDB_READER:
        if (len(values) == 2 and values[0] == "--max-records"
                and re.fullmatch(r"[1-9][0-9]{0,8}", values[1])
                and int(values[1]) <= MAX_PDB_RECORDS):
            return values[1:]
    elif name in ARGUMENTS and values == ARGUMENTS[name]:
        return ()
    raise SymbolIntegrityError("unapproved debug-symbol export command")


def _execution_seconds(result: ExecutionResult) -> float:
    try:
        started = datetime.fromisoformat(result.started_at)
        completed = datetime.fromisoformat(result.completed_at)
    except (AttributeError, TypeError, ValueError) as exc:
        raise SymbolIntegrityError("debug-symbol fallback requires valid execution timestamps") from exc
    if started.tzinfo is None or completed.tzinfo is None or completed < started:
        raise SymbolIntegrityError(
            "debug-symbol fallback requires ordered execution timestamps with UTC offsets")
    return (completed - started).total_seconds()


def build_image_identity(image: object) -> dict[str, str]:
    if (not isinstance(image, Mapping)
            or not isinstance(image.get("image_id"), str)
            or re.fullmatch(r"sha256:[0-9a-f]{64}", image["image_id"]) is None
            or not isinstance(image.get("user"), str)
            or re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*", image["user"]) is None):
        raise SymbolIntegrityError("accepted build reader image identity is invalid")
    return {"image_id": image["image_id"], "user": image["user"]}


def execution_plan(repository_root: Path, run_root: Path) -> dict[str, Any]:
    resolved = resolved_configuration(run_root)
    pins = load_host_pins(run_root, "data/configuration/host-pins.toml")
    if pins.record() != resolved.get("configuration_host_pins"):
        raise SymbolIntegrityError("debug-symbol host-pins identity mismatch")
    catalog = load_catalog(repository_root, resolved_config=resolved)
    tool = catalog.tool(_TOOL_ID)
    if tool.expected_image_id is None or "/usr/bin/python3" not in (
            tool.executable, *tool.additional_executables):
        raise SymbolIntegrityError("managed debug-symbol reader image is not pinned or approved")
    settings = resolved.get("jobs", {}).get("job_debug_symbol_indexing", {}).get("settings", {})
    releases = ComponentReleases(resolved.get("review_policy", {}).get("releases", {}))
    release = releases.values.get("job_debug_symbol_indexing", releases.values.get("platform"))
    return {"schema": "appsec-review/debug-symbol-execution-plan/2",
            "release_id": release,
            "reuse_allowed": release is not None,
            "reuse_unavailable_reason": None if release is not None else "missing_release_identity",
            "runtime_policy": dict(catalog.policy),
            "reader_policy": {"executable": tool.executable,
                              "additional_executables": list(tool.additional_executables),
                              "cpus": tool.cpus,
                              "memory": settings.get("reader", {}).get("memory", "4g"),
                              "pids_limit": tool.pids_limit, "timeout_seconds": tool.timeout_seconds,
                              "output_bytes": tool.output_bytes},
            "fallback": {"image_id": tool.expected_image_id, "user": tool.user}}


def _job_output_dir(job_ctx: Any, artifact_spec: Any, *, instance: str = "default") -> Path:
    if hasattr(job_ctx, "output_dir"):
        return job_ctx.output_dir(artifact_spec, instance=instance)
    inst = instance or "default"
    attempt_root = getattr(job_ctx, "attempt_root", None)
    if inst == "default" and isinstance(attempt_root, Path):
        base = attempt_root
    else:
        attempt_id = str(getattr(job_ctx, "attempt_id", None) or "attempt_0001")
        base = Path(job_ctx.run_root) / "jobs" / artifact_spec.job / inst / attempt_id
    out = base / "out" / artifact_spec.name
    out.mkdir(parents=True, exist_ok=True)
    return out


class ContainerExporter:
    def __init__(self, unit: UnitContext, plan: Mapping[str, Any],
                 build_image: Mapping[str, Any] | None, key: str, *,
                 executor_factory: Callable[[ContainerCatalog, Path], ContainerExecutor] | None = None):
        self.unit = unit
        self.plan = plan
        self.catalog = load_catalog(unit.job.repository_root)
        if execution_plan(unit.job.repository_root, unit.job.run_root) != plan:
            raise SymbolIntegrityError("debug-symbol execution plan changed")
        self.build_image = build_image_identity(build_image) if build_image is not None else None
        # Provision a private bind source, not a customer evidence object. The deployed
        # package is verified at startup; exact byte comparison protects staging custody.
        self.payload = _LAUNCHER.read_bytes()
        relative = (unit.unit_root / "provisioning" / "debug-symbol-export.py").relative_to(
            unit.job.run_root).as_posix()
        self.launcher = safe_path(unit.job.run_root, relative)
        with _PROVISION_LOCK:
            if not self.launcher.is_file() or self.launcher.read_bytes() != self.payload:
                atomic_bytes(self.launcher, self.payload)
                self.launcher.chmod(0o444)
        produces = getattr(unit.job, "produces", ()) or ()
        job_id = getattr(getattr(unit.job, "config", None), "job_id", None)
        if DEBUG_READER_EXECUTIONS in produces or (not produces and job_id == DEBUG_READER_EXECUTIONS.job):
            self.scratch = _job_output_dir(unit.job, DEBUG_READER_EXECUTIONS) / key
        else:
            attempt_root = getattr(unit.job, "attempt_root", None)
            if not isinstance(attempt_root, Path):
                attempt_id = str(getattr(unit.job, "attempt_id", None) or "attempt_0001")
                attempt_root = Path(unit.job.run_root) / "jobs" / str(job_id or "job_debug_symbol_indexing") / "default" / attempt_id
            self.scratch = attempt_root / "artifacts" / "debug-symbols" / "executions" / key
        self.factory = executor_factory or ContainerExecutor
        self.attempts: list[dict[str, Any]] = []
        self.identity = ""

    def _ref(self, path: Path) -> dict[str, Any]:
        try:
            relative = path.relative_to(self.unit.job.run_root).as_posix()
            verified = safe_path(self.unit.job.run_root, relative)
            if not verified.is_file():
                raise ValueError("execution evidence is not a file")
            return {"path": relative, "sha256": file_sha256(verified),
                    "size_bytes": verified.stat().st_size}
        except (OSError, ValueError) as exc:
            raise SymbolIntegrityError("debug-symbol execution evidence integrity failed") from exc

    def _event(self, event: str, name: str, environment: str, started: float, **details) -> None:
        target = self.unit.job.config.settings.get("compiler_target", "clang")
        with _EVENT_LOCK:
            self.unit.job.events.write(
                event, unit_id=self.unit.unit_id, compiler_target=target,
                lane="clang_dwarf" if target == "clang" else "msvc_pdb",
                reader=name, environment=environment, record_count=0, artifact_count=1,
                gap_count=int(details.get("outcome", "succeeded") != "succeeded"),
                duration_ms=max(0, int((time.monotonic() - started) * 1000)), **details)

    def __call__(self, name: str, arguments: Sequence[str], source: Path, *,
                 timeout_seconds: float, max_output_bytes: int) -> bytes:
        values = _export_values(name, arguments)
        if self.launcher.read_bytes() != self.payload:
            raise SymbolIntegrityError("debug-symbol launcher identity changed")
        execution_elapsed = 0.0
        candidates: list[tuple[str, Mapping[str, Any]]] = []
        if self.build_image is not None:
            candidates.append(("build", self.build_image))
        if self.build_image != self.plan["fallback"]:
            candidates.append(("catalog", self.plan["fallback"]))
        for environment, image in candidates:
            remaining = timeout_seconds - execution_elapsed
            if remaining <= 0:
                raise ReaderFailure("tool_timeout")
            template = self.catalog.tool(_TOOL_ID)
            # The launcher must stop the reader before the container's own deadline: its timeout is a
            # named gap for this file, while the executor's timeout stops the whole review.
            budget = min(remaining, template.timeout_seconds - 3)
            tool = replace(template, tag=image["image_id"], expected_image_id=image["image_id"],
                           user=image["user"], timeout_seconds=math.ceil(budget) + 3,
                           output_bytes=min(template.output_bytes, 4096))
            catalog = replace(self.catalog, tools={**self.catalog.tools, tool.tool_id: tool})
            scratch = self.scratch / environment
            request = ExecutionRequest(
                tool_id=tool.tool_id,
                argv=("/usr/bin/python3", "-I", "-S", "-B", _DRIVER, name,
                      str(max_output_bytes), str(budget), *values),
                target_root=source, scratch_root=scratch,
                extra_mounts=(Mount(self.launcher, _DRIVER, True, supplied_platform=True),),
                working_directory="/scratch", file_size_limit_bytes=max_output_bytes + 1,
                memory=self.plan["reader_policy"]["memory"],
                environment={"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "HOME": "/tmp"},
                accepted_exit_codes=frozenset({0, *_GAPS}),
            )
            attempt: dict[str, Any] = {
                "environment": environment, "image_id": image["image_id"],
                "release_id": self.plan["release_id"],
                "launcher_assurance": "supplied_platform_excluded"}
            attempt_started = time.monotonic()
            result = None
            try:
                result = self.factory(catalog, self.unit.job.run_root).execute(request)
            except ValueError as exc:
                self._event("DEBUG_SYMBOL_READER_COMPLETED", name, environment, attempt_started,
                            image_id=image["image_id"], outcome="identity_rejected", output_bytes=0)
                raise SymbolIntegrityError("debug-symbol container identity or isolation changed") from exc
            except ImageUnavailableError:
                outcome = "image_unavailable"
            except Exception:
                self.attempts.append({**attempt, "outcome": "execution_failed"})
                self._event("DEBUG_SYMBOL_READER_COMPLETED", name, environment, attempt_started,
                            image_id=image["image_id"], outcome="execution_failed")
                raise
            finally:
                if scratch.is_dir():
                    scratch.chmod(0o700)
            if result is not None:
                if result.image_id != image["image_id"]:
                    raise SymbolIntegrityError("debug-symbol executed image differs from accepted image")
                receipt = safe_path(self.unit.job.run_root, result.receipt_path)
                attempt["execution"] = self._ref(receipt)
                outcome = ("tool_timeout" if result.timed_out else "tool_oom" if result.oom_killed
                           else "output_limit" if result.file_size_limit_reached
                           else "succeeded" if result.exit_code == 0
                           else _GAPS.get(result.exit_code, "tool_failed"))
                for field, path in (("output", scratch / "export.bin"),
                                    ("diagnostics", scratch / "export.stderr")):
                    if path.exists():
                        attempt[field] = self._ref(path)
                        if path.stat().st_size > max_output_bytes:
                            outcome = "output_limit"
            attempt["outcome"] = outcome
            self.attempts.append(attempt)
            self._event("DEBUG_SYMBOL_READER_COMPLETED", name, environment, attempt_started,
                        image_id=image["image_id"], outcome=outcome,
                        output_bytes=attempt.get("output", {}).get("size_bytes", 0))
            if outcome == "succeeded":
                if "output" not in attempt:
                    raise SymbolIntegrityError("successful debug-symbol export has no retained output")
                if self.launcher.read_bytes() != self.payload:
                    raise SymbolIntegrityError("debug-symbol launcher identity changed")
                self.identity = f"{name}@{image['image_id']}:{self.plan['release_id'] or 'undeclared'}"
                with safe_path(self.unit.job.run_root, attempt["output"]["path"]).open("rb") as stream:
                    data = stream.read(max_output_bytes + 1)
                if (len(data) != attempt["output"]["size_bytes"]
                        or hashlib.sha256(data).hexdigest() != attempt["output"]["sha256"]):
                    raise SymbolIntegrityError("debug-symbol retained export changed")
                return data
            if environment == "build" and outcome in _COMPATIBLE and len(candidates) > 1:
                # ImageUnavailableError precedes launch, so there is no execution to charge in that case.
                if result is not None:
                    execution_elapsed += _execution_seconds(result)
                self._event("DEBUG_SYMBOL_READER_FALLBACK", name, environment, attempt_started,
                            reason=outcome)
                continue
            diagnostics = scratch / "export.stderr"
            detail = None
            if "diagnostics" in attempt:
                with diagnostics.open("rb") as stream:
                    detail = diagnostic_excerpt(stream.read(16384))
            raise ReaderFailure(outcome, detail)
        raise ReaderFailure("tool_unavailable")
