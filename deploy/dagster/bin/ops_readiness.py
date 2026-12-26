"""`run-readiness`: the one-time preparation of a review host (T-057 Phase 0, steps 1-5).

Runs the steps of ``docs/operations/run-readiness.md`` in order — ``host`` (preconditions), ``key``
(operator key, committed anchor, host trust directory), ``images`` (validate, build, smoke, report),
``pin`` (ignored host image bindings), ``sign`` (every pinned image), ``codeql`` (query packs) — each
idempotent, each logged under ``runs/run-readiness/<timestamp>/<step>.log``, and stops at the first step
that fails so the operator reads the log before anything downstream runs. Steps 6-8 (target, stack, gate
run) stay with the runbook: they need the stack scripts and a human reading the gate.

Every external command is printed before it runs. ``--dry-run`` prints them all and changes nothing.
The module shells out to the project's own tools (``containers/build.py``, ``appsec-review``,
``scripts/compile-codeql-queries.sh``); it contains no build logic of its own.
"""
from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tomllib

from host import actual_platform, read_environment

# ops.py runs as __main__, so a class imported from `ops` here would be a different object from the one
# ops.main() catches; this module therefore owns its failure type and reports it itself.
FAILED, REFUSED = 1, 3


class ReadinessError(Exception):
    """A failure the operator should read about; ``code`` becomes the exit status."""

    def __init__(self, message: str, code: int = FAILED) -> None:
        super().__init__(message)
        self.code = code


def say(message: str = "") -> None:
    print(message, flush=True)


STEPS = ("host", "key", "images", "pin", "sign", "codeql")
DEFAULT_PRIVATE_KEY = Path("~/.config/appsec-review/signing/private/operator.pem")
TRUST_ANCHORS = Path("deploy/dagster/trusted-keys")
DEFAULT_CONTEXT = "default"          # the in-WSL engine; Docker Desktop's is "desktop-linux"
EXT4 = "ext4"
MIN_PYTHON = (3, 11)
REPORT_PREFIX = "[run-readiness]"
GIB = 1024**3
CGROUP_ROOT = Path("/sys/fs/cgroup")
ROOT_SLICE_NAME = "appsecreview.slice"
SERVICES_SLICE_NAME = "appsecreview-services.slice"
ACTIONS_SLICE_NAME = "appsecreview-actions.slice"
MIN_ROOT_SLICE_BYTES = 24 * GIB
MIN_SERVICES_SLICE_BYTES = 16 * GIB
TARGET_ROOT_SLICE_GIB = 28
TARGET_SERVICES_SLICE_GIB = 20
SLICE_REMEDIATION_COMMAND = "sudo scripts/configure-wsl-slices.sh"
UNIT_DIRECTORY = Path("/etc/systemd/system")
CAPACITY_DIRECTORY = Path("deploy/dagster/capacity")
CAPACITY_VARIABLE = "APPSEC_REVIEW_CAPACITY"
CAPACITY_OVERLAY_SUFFIX = "-capacity-overlay.toml"
CODE_LOCATION_MEMORY_VARIABLE = "APPSEC_REVIEW_CODE_LOCATION_MEMORY"
CAPACITY_FIX = ("Fix: edit deploy/dagster/.env, run scripts/configure-wsl-slices.sh, then run "
                "deploy/dagster/bin/lifecycle.py reload while no review is running.")
WINDOWS_DRIVE = Path("/mnt/c")
MIN_WINDOWS_DRIVE_BYTES = 10 * GIB
_MEM_UNIT_FACTORS = {
    "": 1,
    "b": 1,
    "k": 1024,
    "kb": 1024,
    "kib": 1024,
    "m": 1024**2,
    "mb": 1024**2,
    "mib": 1024**2,
    "g": GIB,
    "gb": GIB,
    "gib": GIB,
    "t": 1024**4,
    "tb": 1024**4,
    "tib": 1024**4,
}
_MEM_LIMIT_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([A-Za-z]{0,3})\s*$")


@dataclass(frozen=True, slots=True)
class CgroupSliceCheck:
    slice_name: str
    path: Path
    present: bool
    raw: str | None
    limit_bytes: int | None
    min_bytes: int
    target_gib: int
    ok: bool
    error: str | None = None


@dataclass(frozen=True, slots=True)
class CgroupSliceReadiness:
    ok: bool
    checks: tuple[CgroupSliceCheck, ...]
    errors: tuple[str, ...]

    def summary(self) -> str:
        present_checks = [item for item in self.checks if item.present]
        if not present_checks:
            return "not present on this host (skipped)"
        parts = []
        for item in present_checks:
            val = (item.raw or "max") if item.limit_bytes is None else f"{item.limit_bytes / GIB:.2f} GiB"
            parts.append(f"{item.slice_name}={val} ({'ok' if item.ok else 'BELOW MINIMUM'})")
        return ", ".join(parts)


def parse_cgroup_memory_max(raw: str) -> tuple[bool, int | None]:
    text = raw.strip()
    if not text:
        return False, None
    if text.lower() == "max":
        return True, None
    if text.isdigit():
        val = int(text)
        return (True, val) if 0 < val < (1 << 60) else (False, None)
    match = _MEM_LIMIT_RE.match(text)
    if match is None:
        return False, None
    factor = _MEM_UNIT_FACTORS.get(match.group(2).lower())
    if factor is None:
        return False, None
    val = int(float(match.group(1)) * factor)
    return (True, val) if 0 < val < (1 << 60) else (False, None)


def check_cgroup_slice_memory_envelopes(
    *,
    cgroup_root: Path | None = None,
    root_slice_path: Path | None = None,
    services_slice_path: Path | None = None,
    exists_fn: Callable[[Path], bool] | None = None,
    read_text_fn: Callable[[Path], str] | None = None,
) -> CgroupSliceReadiness:
    """Inspect host systemd cgroup v2 slice ``memory.max`` envelopes when present on Linux."""
    path_exists = (lambda p: p.is_file()) if exists_fn is None else exists_fn
    read_text = (lambda p: p.read_text(encoding="utf-8")) if read_text_fn is None else read_text_fn
    base = Path(CGROUP_ROOT if cgroup_root is None else cgroup_root)
    specs: tuple[tuple[str, tuple[Path, ...], int, int], ...] = (
        (
            ROOT_SLICE_NAME,
            (Path(root_slice_path),) if root_slice_path is not None else (base / ROOT_SLICE_NAME / "memory.max",),
            MIN_ROOT_SLICE_BYTES,
            TARGET_ROOT_SLICE_GIB,
        ),
        (
            SERVICES_SLICE_NAME,
            (Path(services_slice_path),)
            if services_slice_path is not None
            else (
                base / SERVICES_SLICE_NAME / "memory.max",
                base / ROOT_SLICE_NAME / SERVICES_SLICE_NAME / "memory.max",
            ),
            MIN_SERVICES_SLICE_BYTES,
            TARGET_SERVICES_SLICE_GIB,
        ),
    )
    checks: list[CgroupSliceCheck] = []
    errors: list[str] = []
    for slice_name, candidates, min_bytes, target_gib in specs:
        existing_paths = [cand for cand in candidates if path_exists(cand)]
        if not existing_paths:
            checks.append(
                CgroupSliceCheck(
                    slice_name=slice_name,
                    path=candidates[0],
                    present=False,
                    raw=None,
                    limit_bytes=None,
                    min_bytes=min_bytes,
                    target_gib=target_gib,
                    ok=True,
                )
            )
            continue
        for path in existing_paths:
            try:
                raw = read_text(path).strip()
            except FileNotFoundError:
                checks.append(
                    CgroupSliceCheck(
                        slice_name=slice_name,
                        path=path,
                        present=False,
                        raw=None,
                        limit_bytes=None,
                        min_bytes=min_bytes,
                        target_gib=target_gib,
                        ok=True,
                    )
                )
                continue
            except OSError as exc:
                err = f"cannot read {slice_name} ({path}): {exc}; run `{SLICE_REMEDIATION_COMMAND}`"
                errors.append(err)
                checks.append(
                    CgroupSliceCheck(
                        slice_name=slice_name,
                        path=path,
                        present=True,
                        raw=None,
                        limit_bytes=None,
                        min_bytes=min_bytes,
                        target_gib=target_gib,
                        ok=False,
                        error=err,
                    )
                )
                continue
            valid, limit_bytes = parse_cgroup_memory_max(raw)
            if not valid:
                err = (
                    f"cgroup slice {slice_name} ({path}) has invalid memory.max={raw!r}; "
                    f"run `{SLICE_REMEDIATION_COMMAND}`"
                )
                errors.append(err)
                checks.append(
                    CgroupSliceCheck(
                        slice_name=slice_name,
                        path=path,
                        present=True,
                        raw=raw,
                        limit_bytes=None,
                        min_bytes=min_bytes,
                        target_gib=target_gib,
                        ok=False,
                        error=err,
                    )
                )
            elif limit_bytes is not None and limit_bytes < min_bytes:
                err = (
                    f"cgroup slice {slice_name} ({path}) memory.max is {limit_bytes} bytes "
                    f"({limit_bytes / GIB:.2f} GiB), below minimum {min_bytes // GIB} GiB "
                    f"(expected {target_gib} GiB); run `{SLICE_REMEDIATION_COMMAND}`"
                )
                errors.append(err)
                checks.append(
                    CgroupSliceCheck(
                        slice_name=slice_name,
                        path=path,
                        present=True,
                        raw=raw,
                        limit_bytes=limit_bytes,
                        min_bytes=min_bytes,
                        target_gib=target_gib,
                        ok=False,
                        error=err,
                    )
                )
            else:
                checks.append(
                    CgroupSliceCheck(
                        slice_name=slice_name,
                        path=path,
                        present=True,
                        raw=raw,
                        limit_bytes=limit_bytes,
                        min_bytes=min_bytes,
                        target_gib=target_gib,
                        ok=True,
                    )
                )
    return CgroupSliceReadiness(ok=not errors, checks=tuple(checks), errors=tuple(errors))


@dataclass(frozen=True, slots=True)
class CapacitySetting:
    """One memory limit: its key in a capacity file, its ``.env`` variable and default, and its slice."""

    key: str
    variable: str
    default: str
    slice_name: str | None


# The defaults are those of compose.yaml and scripts/configure-wsl-slices.sh.
CAPACITY_SETTINGS = (
    CapacitySetting("code_location_memory", CODE_LOCATION_MEMORY_VARIABLE, "14g", None),
    CapacitySetting("slice_memory", "APPSEC_REVIEW_SLICE_MEMORY", "28G", ROOT_SLICE_NAME),
    CapacitySetting("services_slice_memory", "APPSEC_REVIEW_SERVICES_SLICE_MEMORY", "20G", SERVICES_SLICE_NAME),
    CapacitySetting("actions_slice_memory", "APPSEC_REVIEW_ACTIONS_SLICE_MEMORY", "10G", ACTIONS_SLICE_NAME),
)


@dataclass(frozen=True, slots=True)
class HostCapacity:
    """The memory limits a review host must have, from ``deploy/dagster/capacity/<name>.toml``."""

    name: str
    required: Mapping[str, int]


@dataclass(frozen=True, slots=True)
class SliceLimit:
    """One slice memory limit and where it was read; ``limit_bytes`` is None when unlimited."""

    source: Path
    raw: str
    valid: bool
    limit_bytes: int | None


def load_capacity(root: Path, name: str) -> HostCapacity:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
        raise ReadinessError(f"host capacity name {name!r} is not a plain name such as large-native", REFUSED)
    shown = (CAPACITY_DIRECTORY / f"{name}.toml").as_posix()
    try:
        document = tomllib.loads((root / CAPACITY_DIRECTORY / f"{name}.toml").read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise ReadinessError(f"host capacity {name!r} has no file {shown}; correct --capacity or {CAPACITY_VARIABLE} "
                             "in deploy/dagster/.env", REFUSED) from error
    except (OSError, ValueError) as error:
        raise ReadinessError(f"cannot read host capacity {shown}: {error}", REFUSED) from error
    if set(document) != {item.key for item in CAPACITY_SETTINGS}:
        raise ReadinessError(f"{shown} must set exactly " + ", ".join(item.key for item in CAPACITY_SETTINGS), REFUSED)
    required: dict[str, int] = {}
    for key, raw in document.items():
        valid, limit = parse_cgroup_memory_max(raw) if isinstance(raw, str) else (False, None)
        if not valid or limit is None:
            raise ReadinessError(f"{shown}: {key} must be a memory size such as \"26G\", not {raw!r}", REFUSED)
        required[key] = limit
    return HostCapacity(name, required)


def overlay_capacity_name(root: Path, overlay: str) -> str | None:
    """``<name>-capacity-overlay.toml`` needs host capacity ``<name>`` when that capacity file exists."""
    name = PurePosixPath(overlay).name
    if not name.endswith(CAPACITY_OVERLAY_SUFFIX):
        return None
    name = name.removesuffix(CAPACITY_OVERLAY_SUFFIX)
    return name if name and (root / CAPACITY_DIRECTORY / f"{name}.toml").is_file() else None


def required_capacities(root: Path, values: Mapping[str, str], *, overlay: str = "",
                        name: str | None = None) -> tuple[HostCapacity, ...]:
    """Capacities this host must have: the overlay's, plus ``name`` or the one ``.env`` records."""
    names = [overlay_capacity_name(root, overlay), name or values.get(CAPACITY_VARIABLE, "").strip()]
    return tuple(load_capacity(root, item) for item in dict.fromkeys(names) if item)


def capacity_budget_mb(root: Path, name: str) -> int | None:
    """The review memory budget of the capacity's overlay, else the checked-in one."""
    for path in (root / "test" / "acceptance" / f"{name}{CAPACITY_OVERLAY_SUFFIX}", root / "appsec-review.toml"):
        try:
            document = tomllib.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            continue
        except (OSError, ValueError) as error:
            raise ReadinessError(f"cannot read the review memory budget from {path}: {error}", REFUSED) from error
        value = document.get("review_policy", {}).get("resources", {}).get("memory_mb")
        if value is not None:
            return value
    return None


def slice_limits(slice_name: str, *, cgroup_root: Path | None = None, unit_dir: Path | None = None,
                 exists_fn: Callable[[Path], bool] | None = None) -> tuple[SliceLimit, ...]:
    """Live ``memory.max`` of a slice, flat or nested, else ``MemoryMax`` of its installed unit.

    systemd creates a slice only when something runs in it, so an idle host may have only the unit file.
    """
    path_exists = (lambda p: p.is_file()) if exists_fn is None else exists_fn
    base = CGROUP_ROOT if cgroup_root is None else cgroup_root
    parents = (base,) if slice_name == ROOT_SLICE_NAME else (base, base / ROOT_SLICE_NAME)
    found = []
    for path in (parent / slice_name / "memory.max" for parent in parents):
        if not path_exists(path):
            continue
        try:
            raw = path.read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            continue
        except OSError as error:
            found.append(SliceLimit(path, str(error), False, None))
            continue
        found.append(SliceLimit(path, raw, *parse_cgroup_memory_max(raw)))
    unit = (UNIT_DIRECTORY if unit_dir is None else unit_dir) / slice_name
    if found or not path_exists(unit):
        return tuple(found)
    try:
        lines = unit.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        return (SliceLimit(unit, str(error), False, None),)
    raw = next((line.split("=", 1)[1].strip() for line in reversed(lines) if line.startswith("MemoryMax=")), "max")
    return (SliceLimit(unit, raw, *parse_cgroup_memory_max("max" if raw == "infinity" else raw)),)


def actions_budget_errors(limits: Sequence[SliceLimit], budget_mb: int) -> tuple[str, ...]:
    """Tool containers run in the actions slice, so it must hold everything the scheduler may admit."""
    return tuple(
        f"{ACTIONS_SLICE_NAME} ({item.source}) is {item.limit_bytes / GIB:.2f} GiB, below the review memory budget "
        f"review_policy.resources.memory_mb = {budget_mb} ({budget_mb / 1024:.2f} GiB), so tool containers can be "
        "admitted and then killed; raise APPSEC_REVIEW_ACTIONS_SLICE_MEMORY"
        for item in limits if item.limit_bytes is not None and item.limit_bytes < budget_mb * 1024**2)


def check_host_capacity(capacity: HostCapacity, values: Mapping[str, str], *, platform: str,
                        budget_mb: int | None = None, cgroup_root: Path | None = None, unit_dir: Path | None = None,
                        exists_fn: Callable[[Path], bool] | None = None) -> tuple[str, ...]:
    """Every way this host is below ``capacity``: its ``.env`` values, its slices, and the review budget.

    ``values`` are the ``.env`` settings. Native Windows has no slices, so only the container limit applies there.
    """
    errors: list[str] = []
    for item in CAPACITY_SETTINGS:
        if platform == "windows" and item.slice_name is not None:
            continue
        need = capacity.required[item.key]
        wanted = f"{need / GIB:.2f} GiB"
        recorded = values.get(item.variable, "").strip()
        valid, limit = parse_cgroup_memory_max(recorded or item.default)
        if not valid or limit is None:
            errors.append(f"{item.variable}={recorded} in deploy/dagster/.env is not a memory size; it must be at "
                          f"least {wanted}")
        elif limit < need:
            found = f"is {recorded}" if recorded else f"is not set, so the default {item.default} applies"
            errors.append(f"{item.variable} {found}; it must be at least {wanted}")
        if item.slice_name is None:
            continue
        limits = slice_limits(item.slice_name, cgroup_root=cgroup_root, unit_dir=unit_dir, exists_fn=exists_fn)
        if not limits:
            errors.append(f"{item.slice_name} is not installed on this host; it must allow at least {wanted}")
        for live in limits:
            if not live.valid:
                errors.append(f"{item.slice_name} ({live.source}) has an unreadable memory limit: {live.raw}")
            elif live.limit_bytes is not None and live.limit_bytes < need:
                errors.append(f"{item.slice_name} ({live.source}) is {live.limit_bytes / GIB:.2f} GiB; it must be at "
                              f"least {wanted} ({item.variable})")
        if item.slice_name == ACTIONS_SLICE_NAME and budget_mb is not None:
            errors.extend(actions_budget_errors(limits, budget_mb))
    return tuple(errors)


def capacity_refusal(name: str, errors: Sequence[str]) -> str:
    return f"this host is below host capacity {name!r}: " + "; ".join(errors) + ". " + CAPACITY_FIX


def windows_drive_free_bytes() -> int | None:
    """Free bytes on the Windows system drive, or None when WSL does not mount it."""
    try:
        return shutil.disk_usage(WINDOWS_DRIVE).free if os.path.ismount(WINDOWS_DRIVE) else None
    except OSError:
        return None


def windows_drive_warning(free_bytes: int | None) -> str | None:
    if free_bytes is None or free_bytes >= MIN_WINDOWS_DRIVE_BYTES:
        return None
    return (f"warning: the Windows system drive ({WINDOWS_DRIVE}) has {free_bytes / GIB:.2f} GiB free, below "
            f"{MIN_WINDOWS_DRIVE_BYTES // GIB} GiB. Low space can stop the Windows page file growing or make Windows "
            "updates fail during a long review. Free some space first.")


class Host:
    """Everything the steps do to the machine, behind one seam so tests can fake it."""

    def __init__(self, root: Path, log_dir: Path, *, dry_run: bool) -> None:
        self.root = root
        self.log_dir = log_dir
        self.dry_run = dry_run

    def run(self, argv: Sequence[str], step: str, *, capture: bool = False, check: bool = True,
            cwd: Path | None = None, timeout: float | None = None) -> subprocess.CompletedProcess:
        say(f"{REPORT_PREFIX} $ {' '.join(str(a) for a in argv)}")
        if self.dry_run:
            return subprocess.CompletedProcess(list(argv), 0, stdout="", stderr="")
        self.log_dir.mkdir(parents=True, exist_ok=True)
        log = self.log_dir / f"{step}.log"
        with log.open("a", encoding="utf-8") as handle:
            handle.write(f"$ {' '.join(str(a) for a in argv)}\n")
            handle.flush()
            if capture:
                completed = subprocess.run([str(a) for a in argv], cwd=cwd or self.root, text=True, capture_output=True,
                                           timeout=timeout, check=False)
                handle.write(completed.stdout)
                handle.write(completed.stderr)
            else:
                # Long steps (an image build is hours) stream to the console and the log at once, so the
                # operator sees progress and the report without opening the log.
                process = subprocess.Popen([str(a) for a in argv], cwd=cwd or self.root, text=True,
                                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=1)
                assert process.stdout is not None
                for line in process.stdout:
                    handle.write(line)
                    sys.stdout.write(line)
                    sys.stdout.flush()
                process.wait(timeout=timeout)
                completed = subprocess.CompletedProcess(list(argv), process.returncode, stdout="", stderr="")
            handle.write(f"exit {completed.returncode}\n")
        if check and completed.returncode != 0:
            raise ReadinessError(f"{argv[0]} exited {completed.returncode}; see {log}")
        return completed

    def output(self, argv: Sequence[str], step: str, **kwargs) -> str:
        return self.run(argv, step, capture=True, **kwargs).stdout.strip()

    def which(self, name: str) -> str | None:
        return shutil.which(name)

    def exists(self, path: Path) -> bool:
        return path.exists()

    def writable(self, path: Path) -> bool:
        """True when the operator can already write ``path`` (an existing directory they own or can write)."""

        return path.is_dir() and os.access(path, os.W_OK)

    def windows_drive_free_bytes(self) -> int | None:
        return windows_drive_free_bytes() if self.exists(WINDOWS_DRIVE) else None


def appsec_review_cli(root: Path) -> list[str]:
    """The checkout's own ``appsec-review`` entry point, through the venv when there is one."""
    venv = root / ".venv" / "bin" / "appsec-review"
    if venv.is_file():
        return [str(venv)]
    return [sys.executable, "-m", "appsec_review.cli"]


# -- steps ----------------------------------------------------------------------------------------
def step_host(host: Host, args: argparse.Namespace) -> None:
    root = host.root
    if host.which("docker") is None:
        raise ReadinessError("docker is not on PATH", REFUSED)
    context = host.output(["docker", "context", "show"], "host")
    if context != args.docker_context and not host.dry_run:
        raise ReadinessError(
            f"docker context is {context!r} but this host's declared daemon is {args.docker_context!r}. One daemon per "
            "machine, chosen once: images built on one daemon are invisible to the other, and pins and the stack follow "
            f"the daemon. Either `docker context use {args.docker_context}` or, if {context!r} is the daemon this machine "
            f"uses, re-run with --docker-context {context}.", REFUSED)
    say(f"{REPORT_PREFIX} docker context: {context or args.docker_context}")
    say(f"{REPORT_PREFIX} docker: {host.output(['docker', 'info', '--format', '{{.ServerVersion}} {{.Driver}}'], 'host')}")
    if host.which("findmnt") is not None:
        fstype = host.output(["findmnt", "-no", "FSTYPE", "-T", str(root)], "host", check=False)
        if fstype and fstype != EXT4 and not host.dry_run:
            raise ReadinessError(f"checkout {root} is on {fstype!r}, not {EXT4}; the mounted sources must live on WSL ext4, "
                           "never under /mnt/c or /mnt/f (deployment-image-and-source-mount.md)", REFUSED)
        say(f"{REPORT_PREFIX} filesystem: {fstype or 'unknown'}")
    dirty = host.output(["git", "status", "--porcelain", "--untracked-files=no"], "host")
    if dirty and not host.dry_run:
        raise ReadinessError("the checkout has uncommitted changes to tracked files; readiness may commit the "
                             "public anchor and needs it separable:\n" + dirty, REFUSED)
    untracked = host.output(["git", "status", "--porcelain", "--untracked-files=normal"], "host")
    untracked = "\n".join(line for line in untracked.splitlines() if line.startswith("??"))
    if untracked:
        say(f"{REPORT_PREFIX} untracked paths present (left alone, never committed by this script):\n{untracked}")
    say(f"{REPORT_PREFIX} checkout: {host.output(['git', 'rev-parse', '--short', 'HEAD'], 'host')} clean")
    if sys.version_info < MIN_PYTHON:
        raise ReadinessError(f"python {sys.version.split()[0]} is older than {'.'.join(map(str, MIN_PYTHON))}", REFUSED)
    if host.which("openssl") is None:
        raise ReadinessError("openssl is not on PATH (signing needs OpenSSL 3)", REFUSED)
    say(f"{REPORT_PREFIX} {host.output(['openssl', 'version'], 'host')}")
    if not host.exists(root / ".venv" / "bin" / "appsec-review") and not host.dry_run:
        raise ReadinessError("no .venv with appsec-review installed: `python3 -m venv .venv && . .venv/bin/activate && "
                       "python -m pip install -e \".[test]\"`", REFUSED)
    slice_readiness = check_cgroup_slice_memory_envelopes(exists_fn=host.exists)
    if not slice_readiness.ok and not host.dry_run:
        raise ReadinessError("; ".join(slice_readiness.errors), REFUSED)
    if any(item.present for item in slice_readiness.checks):
        say(f"{REPORT_PREFIX} cgroup slices: {slice_readiness.summary()}")
    environment = root / "deploy" / "dagster" / ".env"
    values = read_environment(environment) if host.exists(environment) else {}
    for capacity in required_capacities(root, values, name=getattr(args, "capacity", None)):
        errors = check_host_capacity(capacity, values, platform=actual_platform(),
                                     budget_mb=capacity_budget_mb(root, capacity.name), exists_fn=host.exists)
        if errors and not host.dry_run:
            raise ReadinessError(capacity_refusal(capacity.name, errors), REFUSED)
        say(f"{REPORT_PREFIX} " + ("would refuse: " + capacity_refusal(capacity.name, errors) if errors
                                   else f"host capacity {capacity.name}: ok"))
    warning = windows_drive_warning(host.windows_drive_free_bytes())
    if warning is not None:
        say(f"{REPORT_PREFIX} {warning}")


def step_key(host: Host, args: argparse.Namespace) -> None:
    cli = appsec_review_cli(host.root)
    private_key = Path(os.path.expanduser(str(args.private_key)))
    if host.exists(private_key):
        say(f"{REPORT_PREFIX} operator key present: {private_key} (never overwritten)")
    else:
        host.run([*cli, "signing", "keygen", "--private-key", str(private_key)], "key")
    anchors = host.root / TRUST_ANCHORS
    host.run([*cli, "signing", "export-trust-anchor", "--private-key", str(private_key), "--into", str(anchors)], "key")
    status = host.output(["git", "status", "--porcelain", "--", str(TRUST_ANCHORS)], "key")
    if status:
        host.run(["git", "add", "--", str(TRUST_ANCHORS)], "key")
        host.run(["git", "commit", "-q", "-m", f"Trust anchor: {args.host_label} operator public key"], "key")
        say(f"{REPORT_PREFIX} committed the public anchor (push it yourself)")
    else:
        say(f"{REPORT_PREFIX} committed anchor already current")
    installer = [*cli, "signing", "install-trust-anchors"]
    if os.name != "nt" and (host.dry_run or os.geteuid() != 0):
        installer = ["sudo", *installer]
    host.run(installer, "key")


def step_images(host: Host, args: argparse.Namespace) -> None:
    build = [sys.executable, str(host.root / "containers" / "build.py")]
    host.run([*build, "validate"], "images")
    outcome = host.run([*build, "build", "--all", "--jobs", str(args.jobs), "--continue-on-error"], "images",
                       check=False)
    if outcome.returncode != 0 and not host.dry_run:
        host.run([*build, "report"], "images", check=False)
        raise ReadinessError("one or more images did not build; read the report above and runs/container-builds/<run>/"
                             "logs/<image>.build.log (and .fetch.log). The runbook's rule: an image failing for a reason "
                             "unrelated to the run is disabled in the catalog and recorded, not fixed now. Re-run "
                             "`--from images` afterwards.")
    host.run([*build, "smoke", "--all"], "images")
    host.run([*build, "report"], "images")
    say(f"{REPORT_PREFIX} keep runs/container-builds/<run-id>/summary.json: it is the T-058 measurement")


def step_pin(host: Host, args: argparse.Namespace) -> None:
    cli = appsec_review_cli(host.root)
    host.run([*cli, "update-image-pins"], "pin")
    host.run([*cli, "update-image-pins", "--write"], "pin")
    say(f"{REPORT_PREFIX} host bindings updated in deploy/dagster/host-pins.toml; no tracked pin edits or commit")


DEFAULT_SIGNATURES_DIR = "/var/lib/appsec-review/signing/images"


def image_signatures_dir(root: Path) -> Path:
    """``[signing].image_signatures_dir`` from the checkout's configuration (its documented default otherwise)."""

    try:
        document = tomllib.loads((root / "appsec-review.toml").read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return Path(DEFAULT_SIGNATURES_DIR)
    value = (document.get("signing") or {}).get("image_signatures_dir")
    return Path(value) if isinstance(value, str) and value else Path(DEFAULT_SIGNATURES_DIR)


def step_sign(host: Host, args: argparse.Namespace) -> None:
    cli = appsec_review_cli(host.root)
    private_key = Path(os.path.expanduser(str(args.private_key)))
    signatures = image_signatures_dir(host.root)
    if os.name != "nt" and not host.writable(signatures):
        # The envelope directory lives under /var/lib by default (HAL5000: "Permission denied"); make it
        # once, owned by the operator who signs, like install-trust-anchors makes /etc/appsec-review.
        host.run(["sudo", "install", "-d", "-m", "0755", "-o", str(os.getuid()), "-g", str(os.getgid()),
                  str(signatures)], "sign")
    host.run([*cli, "signing", "sign-image", "--all-pinned", "--private-key", str(private_key)], "sign")
    say(f"{REPORT_PREFIX} image enforcement stays disabled for the first runs; the signatures are ready for when "
        "[signing] image_enforcement becomes \"required\"")


def step_codeql(host: Host, args: argparse.Namespace) -> None:
    host.run(["bash", str(host.root / "scripts" / "compile-codeql-queries.sh")], "codeql", timeout=None)


HANDLERS: dict[str, Callable[[Host, argparse.Namespace], None]] = {
    "host": step_host, "key": step_key, "images": step_images, "pin": step_pin, "sign": step_sign, "codeql": step_codeql,
}


def selected_steps(args: argparse.Namespace) -> tuple[str, ...]:
    if args.only:
        return (args.only,)
    start = STEPS.index(args.start)
    return STEPS[start:]


def run(args: argparse.Namespace, root: Path, host_factory: Callable[..., Host] | None = None) -> int:
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    log_dir = root / "runs" / "run-readiness" / stamp
    host = (host_factory or Host)(root, log_dir, dry_run=args.dry_run)
    steps = selected_steps(args)
    say(f"{REPORT_PREFIX} steps: {' -> '.join(steps)}{' (dry run)' if args.dry_run else ''}; logs: {log_dir}")
    for step in steps:
        say(f"{REPORT_PREFIX} == {step}")
        try:
            HANDLERS[step](host, args)
        except ReadinessError as error:
            print(f"error: {error}", file=sys.stderr, flush=True)
            say(f"{REPORT_PREFIX} == {step}: FAILED; fix it and resume with --from {step}")
            return error.code
        say(f"{REPORT_PREFIX} == {step}: done")
    say(f"{REPORT_PREFIX} finished steps 1-5 of docs/operations/run-readiness.md; next, by hand: step 6 (clone the "
        "target at its tag), 7 (.venv/bin/python deploy/dagster/bin/bootstrap.py; scripts/stack-rebuild.sh; "
        "scripts/stack-start.sh --target <name> --overlay none --recording record) and 8 (the gate run with "
        ".venv/bin/python deploy/dagster/bin/stepwise.py)")
    return 0


def register(commands, add, root: Path) -> None:
    sub = add("run-readiness", lambda args: run(args, root),
              "Prepare this host for review runs: preconditions, key and anchor, build/smoke/report every image, "
              "re-pin, sign, compile CodeQL packs (run-readiness.md steps 1-5).", dry_run=True, url=False)
    sub.add_argument("--from", dest="start", choices=STEPS, default=STEPS[0], metavar="STEP",
                     help=f"start at this step and run the rest in order: {', '.join(STEPS)} (default: host)")
    sub.add_argument("--only", choices=STEPS, metavar="STEP", help="run just this one step")
    sub.add_argument("--jobs", type=int, default=4, help="parallel image builds (default %(default)s)")
    sub.add_argument("--docker-context", default=DEFAULT_CONTEXT, metavar="NAME",
                     help="the one Docker daemon this machine uses for the review: `default` for an engine installed "
                          "inside WSL (HAL5000), `desktop-linux` for Docker Desktop's engine (default: %(default)s)")
    sub.add_argument("--capacity", metavar="NAME",
                     help="host step: refuse unless this host has the memory limits of deploy/dagster/capacity/NAME.toml, "
                          f"for example large-native (default: {CAPACITY_VARIABLE} in deploy/dagster/.env, else no check)")
    sub.add_argument("--private-key", type=Path, default=DEFAULT_PRIVATE_KEY,
                     help=f"operator signing key (default: {DEFAULT_PRIVATE_KEY}); created by the key step if absent")
    sub.add_argument("--host-label", default=os.uname().nodename if hasattr(os, "uname") else "host",
                     help="name used in the anchor and re-pin commit messages (default: this host's name)")
