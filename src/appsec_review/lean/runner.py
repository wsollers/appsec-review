"""Offline, resource-capped ``tool-lean`` execution, on the server fleet unless a job allows a local container."""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import os
from pathlib import Path
from typing import Any

from appsec_review.container_runtime.catalog import ContainerCatalog, load_catalog
from appsec_review.container_runtime.executor import (
    ContainerExecutor,
    ExecutionRequest,
    ExecutionResult,
    ImageUnavailableError,
    Mount,
)
from appsec_review.signing.core import SignatureVerificationError

from .contracts import (
    DEFAULT_LEAN_HEARTBEATS,
    DEFAULT_LEAN_MEMORY_MB,
    DEFAULT_LEAN_NUM_THREADS,
    DEFAULT_MEMORY_LIMIT,
    DEFAULT_MEMORY_SWAP_LIMIT,
    LEAN_TOOL_ID,
)
from .fleet import LEAN_FLEET_ENV, FleetExecutor

# Statuses of a command that Lean never got to run. They say nothing about the Lean code.
NOT_RUN_STATUSES = frozenset({"image_unavailable", "execution_error"})
ExecutorFactory = Callable[[ContainerCatalog, Path], ContainerExecutor]


def fleet_or_local(catalog: ContainerCatalog, run_root: Path) -> ContainerExecutor:
    """The server fleet if one is configured, otherwise a container on this machine.

    For the jobs whose few small Lean runs any review host can do. Every other job runs only on the fleet.
    """
    return (FleetExecutor if os.environ.get(LEAN_FLEET_ENV) else ContainerExecutor)(catalog, run_root)


@dataclass(frozen=True, slots=True)
class LeanCommandOutcome:
    ok: bool
    status: str  # "succeeded" | "nonzero_exit" | "timeout" | "oom" | "image_unavailable" | "execution_error"
    exit_code: int | None
    stdout: str
    stderr: str
    receipt_path: Path | None
    error_detail: str | None = None


class LeanContainerRunner:
    """Execute bounded offline ``lake`` / ``lean`` / ``leanchecker`` commands inside ``tool-lean``."""

    def __init__(
        self,
        *,
        repository_root: Path,
        run_root: Path,
        resolved_config: Mapping[str, Any] | None = None,
        tool_id: str = LEAN_TOOL_ID,
        memory: str = DEFAULT_MEMORY_LIMIT,
        memory_swap: str = DEFAULT_MEMORY_SWAP_LIMIT,
        lean_num_threads: int = DEFAULT_LEAN_NUM_THREADS,
        lean_memory_mb: int = DEFAULT_LEAN_MEMORY_MB,
        lean_max_heartbeats: int = DEFAULT_LEAN_HEARTBEATS,
        executor_factory: ExecutorFactory | None = None,
    ) -> None:
        self.repository_root = Path(repository_root).resolve()
        self.run_root = Path(run_root).resolve()
        self.resolved_config = resolved_config
        self.tool_id = tool_id
        self.memory = memory
        self.memory_swap = memory_swap
        self.lean_num_threads = lean_num_threads
        self.lean_memory_mb = lean_memory_mb
        self.lean_max_heartbeats = lean_max_heartbeats
        self._executor_factory = executor_factory
        self._catalog: ContainerCatalog | None = None

    def _load_executor(self) -> ContainerExecutor:
        if self._catalog is None:
            # Load without failing if manual tool-lean has no host-pins entry yet.
            self._catalog = load_catalog(self.repository_root, resolved_config=None)
            if self.resolved_config is not None:
                pins = (
                    (self.resolved_config.get("configuration_host_pins") or {})
                    .get("document", {})
                    .get("images", {})
                )
                tool = self._catalog.tools.get(self.tool_id)
                if tool is not None and isinstance(pins, Mapping) and tool.tag in pins:
                    from dataclasses import replace
                    from types import MappingProxyType

                    bound_tool = replace(tool, expected_image_id=str(pins[tool.tag]))
                    self._catalog = ContainerCatalog(
                        self._catalog.source,
                        self._catalog.runtime_policy,
                        self._catalog.policy,
                        MappingProxyType({**dict(self._catalog.tools), self.tool_id: bound_tool}),
                    )
        factory = self._executor_factory or FleetExecutor
        return factory(self._catalog, self.run_root)

    def image_id(self) -> str:
        """The ID of the image that a command would run in now. Raises if it is missing or not the pinned one."""
        executor = self._load_executor()
        return executor.resolve_image(executor.catalog.tool(self.tool_id))

    def base_environment(self, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        env = {
            "HOME": "/tmp",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "LEAN_NUM_THREADS": str(self.lean_num_threads),
            "LAKE_NO_CACHE": "true",
        }
        if extra:
            env.update({str(k): str(v) for k, v in extra.items()})
        return env

    def lean_flags(self) -> tuple[str, ...]:
        return (
            "-DwarningAsError=true",
            "-M",
            str(self.lean_memory_mb),
            "-T",
            str(self.lean_max_heartbeats),
        )

    def execute(
        self,
        argv: Sequence[str],
        *,
        target_mount_dir: Path,
        scratch_dir: Path,
        working_directory: str = "/scratch",
        extra_mounts: Sequence[Mount] = (),
        environment: Mapping[str, str] | None = None,
    ) -> LeanCommandOutcome:
        """Run ``argv`` in ``tool-lean`` and return a normalized non-raising ``LeanCommandOutcome``."""
        scratch_dir.mkdir(parents=True, exist_ok=True)
        target_mount_dir.mkdir(parents=True, exist_ok=True)
        try:
            executor = self._load_executor()
            request = ExecutionRequest(
                tool_id=self.tool_id,
                argv=tuple(str(item) for item in argv),
                target_root=target_mount_dir,
                scratch_root=scratch_dir,
                extra_mounts=tuple(extra_mounts),
                environment=self.base_environment(environment),
                working_directory=working_directory,
                memory=self.memory,
                memory_swap=self.memory_swap,
            )
            result: ExecutionResult = executor.execute(request)
        except ImageUnavailableError as exc:
            return LeanCommandOutcome(
                ok=False,
                status="image_unavailable",
                exit_code=None,
                stdout="",
                stderr="",
                receipt_path=None,
                error_detail=f"ImageUnavailableError: {exc}",
            )
        except SignatureVerificationError as exc:
            return LeanCommandOutcome(
                ok=False,
                status="image_unavailable",
                exit_code=None,
                stdout="",
                stderr="",
                receipt_path=None,
                error_detail=f"SignatureVerificationError: {exc}",
            )
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception as exc:  # noqa: BLE001
            return LeanCommandOutcome(
                ok=False,
                status="execution_error",
                exit_code=None,
                stdout="",
                stderr="",
                receipt_path=None,
                error_detail=f"{type(exc).__name__}: {exc}",
            )

        stdout_file = self.run_root / result.stdout_path
        stderr_file = self.run_root / result.stderr_path
        receipt_file = self.run_root / result.receipt_path
        stdout_text = stdout_file.read_text(encoding="utf-8", errors="replace") if stdout_file.is_file() else ""
        stderr_text = stderr_file.read_text(encoding="utf-8", errors="replace") if stderr_file.is_file() else ""

        if result.timed_out or result.exit_code == 124:
            return LeanCommandOutcome(
                ok=False,
                status="timeout",
                exit_code=result.exit_code,
                stdout=stdout_text,
                stderr=stderr_text,
                receipt_path=receipt_file if receipt_file.is_file() else None,
                error_detail="tool-lean execution timed out",
            )
        if result.oom_killed or result.exit_code == 137:
            return LeanCommandOutcome(
                ok=False,
                status="oom",
                exit_code=result.exit_code,
                stdout=stdout_text,
                stderr=stderr_text,
                receipt_path=receipt_file if receipt_file.is_file() else None,
                error_detail=f"tool-lean exceeded memory cap ({self.memory})"
                if result.oom_killed or not isinstance(executor, FleetExecutor) else
                "tool-lean was killed before it finished; the receipt says more",
            )
        if result.exit_code != 0:
            return LeanCommandOutcome(
                ok=False,
                status="nonzero_exit",
                exit_code=result.exit_code,
                stdout=stdout_text,
                stderr=stderr_text,
                receipt_path=receipt_file if receipt_file.is_file() else None,
                error_detail=(stderr_text or stdout_text).strip()[-400:] or f"exit_code={result.exit_code}",
            )
        return LeanCommandOutcome(
            ok=True,
            status="succeeded",
            exit_code=0,
            stdout=stdout_text,
            stderr=stderr_text,
            receipt_path=receipt_file if receipt_file.is_file() else None,
        )
