"""Fail-closed non-execution policy gate for PoC generation (T-175).

Dynamic PoC execution is strictly prohibited until the dedicated sandbox architecture and explicit
operator approval gate in T-175 are ratified. Every settings load, static check, container command
and published handoff passes through this module so no flag, caller or adapter can execute
generated PoC code.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath
import re
from typing import Any, Mapping, Sequence

GENERATED_CODE_EXECUTION_POLICY = "not_performed_by_policy"
POC_EXECUTION_BLOCKED_CODE = "dynamic_poc_execution_prohibited_pending_t175_sandbox_approval"
SANDBOX_EXECUTION_SCHEMA = "appsec-review/poc-sandbox-execution/1"
SANDBOX_REPRO_VALIDATION_SCHEMA = "appsec-review/remediation-sandbox-repro-validation/1"

_FORBIDDEN_EXECUTION_FLAGS = frozenset({
    "execute_poc",
    "dynamic_execution",
    "allow_dynamic_execution",
    "run_generated_code",
    "sandbox_execution",
    "execute_generated_code",
    "enable_poc_execution",
})

_FORBIDDEN_RUNNERS = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "fish", "powershell", "pwsh", "cmd", "cmd.exe",
    "node", "nodejs", "deno", "bun", "ruby", "bundle", "rspec", "php", "phpunit",
    "pytest", "nosetests", "java", "mvn", "gradle", "gradlew", "dotnet", "cargo", "go", "perl",
})

_SANDBOX_SHELL_DENYLIST = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "fish", "powershell", "pwsh", "cmd", "cmd.exe",
    "curl", "wget", "nc", "ncat", "netcat", "ssh", "scp", "socat", "docker", "podman",
})

_SANDBOX_INTERPRETERS = frozenset({
    "python", "python3", "node", "nodejs", "java", "ruby", "php",
})

_COMPILE_ONLY_COMPILERS = frozenset({
    "clang", "clang++", "gcc", "g++", "cc", "c++", "javac", "rustc", "csc",
})

_INSPECTION_TOOLS = frozenset({"nm", "objdump", "readelf", "find"})
_NUMERIC_NONROOT_USER = re.compile(r"[1-9][0-9]*:[1-9][0-9]*")


@dataclass(frozen=True, slots=True)
class SandboxIsolationConstraints:
    """Mandatory container isolation envelope when ``execute_in_sandbox=True``."""

    network: str = "none"
    cap_drop: tuple[str, ...] = ("ALL",)
    no_new_privileges: bool = True
    read_only_rootfs: bool = True
    read_only_workspace: bool = True
    scratch_tmpfs: str = "/tmp:rw,noexec,nosuid,size=256m"
    timeout_seconds: int = 30
    output_bytes: int = 65536
    host_execution_allowed: bool = False


class PocExecutionBlockedByPolicyError(RuntimeError, ValueError):
    """Raised whenever any configuration, caller or command attempts unauthorized PoC execution."""

    def __init__(self, detail: str = "") -> None:
        message = POC_EXECUTION_BLOCKED_CODE if not detail else f"{POC_EXECUTION_BLOCKED_CODE}: {detail}"
        super().__init__(message)
        self.code = POC_EXECUTION_BLOCKED_CODE


def _check_mapping_for_execution_flags(
    mapping: Mapping[str, Any],
    prefix: str = "",
    *,
    allow_opt_in_sandbox: bool = False,
) -> None:
    for key in _FORBIDDEN_EXECUTION_FLAGS:
        if key in mapping:
            value = mapping[key]
            where = f"{prefix}.{key}" if prefix else key
            raise PocExecutionBlockedByPolicyError(f"{where}={value!r}")
    if "execute_in_sandbox" in mapping:
        where = f"{prefix}.execute_in_sandbox" if prefix else "execute_in_sandbox"
        value = mapping["execute_in_sandbox"]
        if not allow_opt_in_sandbox or type(value) is not bool:
            raise PocExecutionBlockedByPolicyError(f"{where}={value!r}")
    if "sandbox_timeout_seconds" in mapping:
        where = f"{prefix}.sandbox_timeout_seconds" if prefix else "sandbox_timeout_seconds"
        value = mapping["sandbox_timeout_seconds"]
        if not allow_opt_in_sandbox or type(value) is not int or not 1 <= value <= 600:
            raise PocExecutionBlockedByPolicyError(f"{where}={value!r}")
    if "generated_code_execution" in mapping and mapping["generated_code_execution"] != GENERATED_CODE_EXECUTION_POLICY:
        raise PocExecutionBlockedByPolicyError(
            f"generated_code_execution={mapping['generated_code_execution']!r}"
        )
    if "runtime_verified" in mapping and mapping["runtime_verified"] is not False:
        raise PocExecutionBlockedByPolicyError(f"runtime_verified={mapping['runtime_verified']!r}")
    if "execution" in mapping and mapping["execution"] not in (GENERATED_CODE_EXECUTION_POLICY, "never"):
        raise PocExecutionBlockedByPolicyError(f"execution={mapping['execution']!r}")


def enforce_poc_non_execution(
    *,
    generated_code_execution: Any = GENERATED_CODE_EXECUTION_POLICY,
    runtime_verified: Any = False,
    result_id: Any = None,
    execute_poc: Any = False,
    execute_in_sandbox: Any = False,
    sandbox_timeout_seconds: Any = 30,
    settings_mapping: Mapping[str, Any] | None = None,
    **extra_flags: Any,
) -> dict[str, Any]:
    """Fail closed if any parameter or configuration requests unapproved dynamic PoC execution."""
    if extra_flags:
        bad_key, bad_val = next(iter(sorted(extra_flags.items())))
        raise PocExecutionBlockedByPolicyError(f"{bad_key}={bad_val!r}")
    if execute_poc is not False:
        raise PocExecutionBlockedByPolicyError(f"execute_poc={execute_poc!r}")
    if type(execute_in_sandbox) is not bool:
        raise PocExecutionBlockedByPolicyError(f"execute_in_sandbox={execute_in_sandbox!r}")
    if type(sandbox_timeout_seconds) is not int or not 1 <= sandbox_timeout_seconds <= 600:
        raise PocExecutionBlockedByPolicyError(f"sandbox_timeout_seconds={sandbox_timeout_seconds!r}")
    if generated_code_execution != GENERATED_CODE_EXECUTION_POLICY:
        raise PocExecutionBlockedByPolicyError(f"generated_code_execution={generated_code_execution!r}")
    if runtime_verified is not False:
        raise PocExecutionBlockedByPolicyError(f"runtime_verified={runtime_verified!r}")
    if result_id is not None:
        raise PocExecutionBlockedByPolicyError(f"result_id={result_id!r}")
    if isinstance(settings_mapping, Mapping):
        _check_mapping_for_execution_flags(settings_mapping, allow_opt_in_sandbox=True)
        for section in ("build", "policy"):
            nested = settings_mapping.get(section)
            if isinstance(nested, Mapping):
                _check_mapping_for_execution_flags(nested, section, allow_opt_in_sandbox=False)
    return {
        "generated_code_execution": GENERATED_CODE_EXECUTION_POLICY,
        "execution": GENERATED_CODE_EXECUTION_POLICY,
        "runtime_verified": False,
        "result_id": None,
    }


def _option_values(argv: Sequence[str], flag: str) -> list[str]:
    values: list[str] = []
    idx = 0
    prefix = f"{flag}="
    while idx < len(argv):
        token = argv[idx]
        if token == "--" or token == "--entrypoint":
            break
        if token == flag and idx + 1 < len(argv):
            values.append(argv[idx + 1])
            idx += 2
            continue
        if token.startswith(prefix):
            values.append(token[len(prefix):])
        idx += 1
    return values


def validate_sandbox_docker_command(
    docker_argv: Sequence[str],
    *,
    timeout_seconds: int,
    output_bytes: int,
    require_read_only_workspace: bool = True,
) -> dict[str, Any]:
    """Verify mandatory container isolation flags before any opt-in sandbox command runs."""
    if not docker_argv or any(not isinstance(part, str) or not part or "\0" in part for part in docker_argv):
        raise PocExecutionBlockedByPolicyError("sandbox docker argv is empty or malformed")
    if tuple(docker_argv[:2]) != ("docker", "run") or "--rm" not in docker_argv:
        raise PocExecutionBlockedByPolicyError("host execution is prohibited; docker run --rm is required")
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 600:
        raise PocExecutionBlockedByPolicyError(f"sandbox timeout_seconds out of bounds: {timeout_seconds!r}")
    if type(output_bytes) is not int or not 1 <= output_bytes <= 2**28:
        raise PocExecutionBlockedByPolicyError(f"sandbox output_bytes out of bounds: {output_bytes!r}")

    header = list(docker_argv[:docker_argv.index("--entrypoint")]) if "--entrypoint" in docker_argv else list(docker_argv)
    if "--privileged" in header or any(tok == "--cap-add" or tok.startswith("--cap-add=") for tok in header):
        raise PocExecutionBlockedByPolicyError("sandbox container cannot be privileged or add capabilities")

    networks = _option_values(docker_argv, "--network")
    if networks != ["none"]:
        raise PocExecutionBlockedByPolicyError(f"sandbox requires --network none; got {networks!r}")

    cap_drops = [val.upper() for val in _option_values(docker_argv, "--cap-drop")]
    if "ALL" not in cap_drops:
        raise PocExecutionBlockedByPolicyError(f"sandbox requires --cap-drop ALL; got {cap_drops!r}")

    sec_opts = _option_values(docker_argv, "--security-opt")
    if not any(opt in {"no-new-privileges", "no-new-privileges:true"} for opt in sec_opts):
        raise PocExecutionBlockedByPolicyError("sandbox requires --security-opt no-new-privileges")

    if "--read-only" not in header:
        raise PocExecutionBlockedByPolicyError("sandbox requires --read-only root filesystem")

    users = _option_values(docker_argv, "--user")
    if len(users) != 1 or not _NUMERIC_NONROOT_USER.fullmatch(users[0]):
        raise PocExecutionBlockedByPolicyError(f"sandbox requires numeric non-root --user; got {users!r}")

    pids = _option_values(docker_argv, "--pids-limit")
    if len(pids) != 1 or not pids[0].isdigit() or int(pids[0]) < 1:
        raise PocExecutionBlockedByPolicyError("sandbox requires positive --pids-limit")

    tmpfs_mounts = _option_values(docker_argv, "--tmpfs")
    tmp_spec = next((spec for spec in tmpfs_mounts if spec.startswith("/tmp:")), None)
    if tmp_spec is None or "nosuid" not in tmp_spec or "size=" not in tmp_spec:
        raise PocExecutionBlockedByPolicyError(f"sandbox requires bounded /tmp tmpfs with nosuid; got {tmpfs_mounts!r}")

    mounts = _option_values(docker_argv, "--mount")
    if any("docker.sock" in spec for spec in mounts):
        raise PocExecutionBlockedByPolicyError("sandbox must never mount docker.sock")
    workspace_mounts = [spec for spec in mounts if "dst=/workspace" in spec]
    if not workspace_mounts:
        raise PocExecutionBlockedByPolicyError("sandbox requires an explicit /workspace mount")
    if require_read_only_workspace:
        for spec in workspace_mounts:
            parts = set(spec.split(","))
            if "readonly" not in parts and "ro" not in parts:
                raise PocExecutionBlockedByPolicyError(f"sandbox runtime /workspace mount must be readonly: {spec}")

    return {
        "network": "none",
        "cap_drop": ["ALL"],
        "no_new_privileges": True,
        "read_only_rootfs": True,
        "read_only_workspace": bool(require_read_only_workspace),
        "scratch_tmpfs": tmp_spec,
        "timeout_seconds": timeout_seconds,
        "output_bytes": output_bytes,
        "host_execution": False,
    }


def guard_sandbox_command(
    argv: Sequence[str],
    *,
    execute_in_sandbox: bool,
    stage: str,
    scratch_prefix: str = "/workspace/",
) -> None:
    """Validate the inner container command vector for opt-in sandbox link or run stages."""
    if execute_in_sandbox is not True:
        raise PocExecutionBlockedByPolicyError("execute_in_sandbox=False prohibits dynamic PoC link or execution")
    if not argv or not all(isinstance(part, str) and part and "\0" not in part for part in argv):
        raise PocExecutionBlockedByPolicyError("empty or malformed sandbox command vector")
    if not scratch_prefix.startswith("/workspace/") or ".." in scratch_prefix.split("/"):
        raise PocExecutionBlockedByPolicyError(f"invalid sandbox scratch prefix: {scratch_prefix!r}")
    binary = PurePosixPath(argv[0].replace("\\", "/")).name.lower()
    if binary in _SANDBOX_SHELL_DENYLIST:
        raise PocExecutionBlockedByPolicyError(f"shell or network binary denied in sandbox: {binary}")

    if stage == "link":
        if not (binary in _COMPILE_ONLY_COMPILERS
                or any(binary.startswith(f"{n}-") for n in ("clang", "clang++", "gcc", "g++"))):
            raise PocExecutionBlockedByPolicyError(f"unapproved sandbox compiler/linker: {binary}")
        if "-o" not in argv:
            raise PocExecutionBlockedByPolicyError("sandbox link command must specify -o output inside scratch")
        out_idx = argv.index("-o")
        if out_idx + 1 >= len(argv) or not argv[out_idx + 1].startswith(scratch_prefix) or ".." in argv[out_idx + 1].split("/"):
            raise PocExecutionBlockedByPolicyError("sandbox link output escapes scratch directory")
        return

    if stage == "run":
        if argv[0].startswith(scratch_prefix) and ".." not in argv[0].split("/"):
            if len(argv) == 1 or (len(argv) == 2 and argv[1] == "--control"):
                return
            raise PocExecutionBlockedByPolicyError(f"unexpected sandbox binary arguments: {list(argv[1:])!r}")
        if binary in _SANDBOX_INTERPRETERS:
            if len(argv) >= 2:
                script = argv[1]
                rest = tuple(argv[2:])
                if (script.startswith(scratch_prefix) and ".." not in script.split("/")
                        and rest in ((), ("--control",))):
                    return
            raise PocExecutionBlockedByPolicyError(f"sandbox interpreter arguments denied: {list(argv)!r}")
        raise PocExecutionBlockedByPolicyError(f"unapproved sandbox run entrypoint: {argv[0]!r}")

    raise PocExecutionBlockedByPolicyError(f"unknown sandbox command stage: {stage!r}")


def guard_command_against_poc_execution(argv: Sequence[str]) -> None:
    """Refuse any container command vector that could link and run or interpret a generated PoC."""
    if not argv or not all(isinstance(part, str) and part for part in argv):
        raise PocExecutionBlockedByPolicyError("empty or malformed command vector")
    binary = PurePosixPath(argv[0].replace("\\", "/")).name.lower()
    if binary in ("python", "python3"):
        if len(argv) >= 5 and argv[1].endswith("/ast_reduce.py") and "--" in argv and "-fsyntax-only" in argv:
            return
        raise PocExecutionBlockedByPolicyError(f"interpreter execution denied for {argv[0]}")
    if binary in _FORBIDDEN_RUNNERS:
        raise PocExecutionBlockedByPolicyError(f"runtime runner denied: {binary}")
    if binary in _INSPECTION_TOOLS:
        return
    if binary in _COMPILE_ONLY_COMPILERS or any(binary.startswith(f"{n}-") for n in ("clang", "clang++", "gcc", "g++")):
        if "-fsyntax-only" in argv or "-c" in argv or "--emit=metadata" in argv:
            return
        raise PocExecutionBlockedByPolicyError(f"compiler command lacks compile-only flag: {binary}")
    raise PocExecutionBlockedByPolicyError(f"unapproved command binary: {binary}")


__all__ = [
    "GENERATED_CODE_EXECUTION_POLICY",
    "POC_EXECUTION_BLOCKED_CODE",
    "PocExecutionBlockedByPolicyError",
    "SANDBOX_EXECUTION_SCHEMA",
    "SANDBOX_REPRO_VALIDATION_SCHEMA",
    "SandboxIsolationConstraints",
    "enforce_poc_non_execution",
    "guard_command_against_poc_execution",
    "guard_sandbox_command",
    "validate_sandbox_docker_command",
]
