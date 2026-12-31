"""Keep local Dagster deployments bound to one native host workspace."""

from __future__ import annotations
import argparse
from collections.abc import Mapping, Sequence
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys


PROJECT_PREFIX = "appsec-review-dagster"
PLATFORMS = {"windows", "wsl", "linux"}
GITHUB_TOKEN = "GITHUB_TOKEN"
# Ambient overrides that would make `gh auth token` echo another identity instead of the stored login.
GH_OVERRIDES = ("GH_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", GITHUB_TOKEN)


def compose_environment(environ: dict[str, str] | None = None) -> dict[str, str]:
    """Compose's environment, carrying GITHUB_TOKEN from this shell's `gh` login when it is unset.

    Whichever shell or agent creates the code-location, source-history enrichment gets the same
    login. An explicitly set GITHUB_TOKEN (even empty, to opt out) is used as is. The token is
    never printed.
    """
    environment = dict(os.environ if environ is None else environ)
    if GITHUB_TOKEN in environment:
        return environment
    gh = shutil.which("gh")
    token, reason = "", "gh is not installed"
    if gh is not None:
        lookup = {key: value for key, value in environment.items() if key not in GH_OVERRIDES}
        try:
            completed = subprocess.run([gh, "auth", "token", "--hostname", "github.com"], env=lookup,
                                       capture_output=True, text=True, timeout=30, check=False)
            token = completed.stdout.strip() if completed.returncode == 0 else ""
            reason = ("gh has no github.com login" if "unknown" not in completed.stderr
                      else "gh is too old for `gh auth token` (2.17 or later is required)")
        except (OSError, subprocess.TimeoutExpired):
            reason = "gh auth token did not complete"
    if token:
        environment[GITHUB_TOKEN] = token
        print("GITHUB_TOKEN: using this shell's gh login for source-history GitHub enrichment", file=sys.stderr)
    else:
        print(f"GITHUB_TOKEN: unset and {reason}; source-history GitHub enrichment will record "
              "github_credentials_missing", file=sys.stderr)
    return environment


COPILOT_PROFILES = {"copilot-dev", "copilot-prod", "copilot-carbon-prod",
                   "copilot-prod-astra-6.2", "copilot-prod-opus-5.5", "copilot-prod-opus-5.6", "copilot-prod-hybrid", "copilot-prod-neon",
                   "copilot-prod-neon-hydrogen", "copilot-prod-neon-no-build",
                   "copilot-fast-triage",
                   "copilot-dev-astra-6.2", "copilot-dev-gemini", "copilot-dev-opus-5.5"}
RUNTIME_PROFILES = ("dev", "prod", "fast-triage", "copilot-dev", "copilot-prod", "copilot-carbon-prod",
                   "copilot-prod-astra-6.2", "copilot-prod-opus-5.5", "copilot-prod-opus-5.6", "copilot-prod-hybrid", "copilot-prod-neon",
                   "copilot-prod-neon-hydrogen", "copilot-prod-neon-no-build",
                   "copilot-fast-triage",
                   "copilot-dev-astra-6.2", "copilot-dev-gemini", "copilot-dev-opus-5.5", "wsollers1-dev")
# Compose launches the application services only by this exact, host-verified image ID.
IMAGE_VARIABLE = "APPSEC_REVIEW_DAGSTER_IMAGE"
# Every Compose service that runs IMAGE_VARIABLE; a unit test keeps this equal to the compose files.
IMAGE_SERVICES = ("code-location", "webserver", "daemon")
# The in-container gate that verifies the running image before the code server starts; the service's
# command starts with it and the service receives IMAGE_VARIABLE (unit tests and smoke.py check both).
SELF_CHECK_SERVICE = "code-location"
SELF_CHECK_COMMAND = ("python", "-m", "appsec_review.signing.container_self_check", "--")
# The launch step that follows the gate: it verifies the mounted runtime assets, measures the
# implementation-release manifest from the mounted checkout and execs the command that follows it
# (docs/architecture/deployment-image-and-source-mount.md).
LAUNCH_COMMAND = ("python", "-m", "appsec_review.runtime.release", "--root", "/opt/app", "--verify-assets", "--exec")
# Fills the variable for Compose actions that never create containers (config, ps, logs, stop).
UNVERIFIED_IMAGE = "sha256:" + "0" * 64
# The webserver's loopback host port; compose.yaml publishes ${APPSEC_DAGSTER_WEB_PORT:-3000}.
WEB_PORT_VARIABLE = "APPSEC_DAGSTER_WEB_PORT"
DEFAULT_WEB_PORT = 3000
CBMC_VARIABLE = "APPSEC_REVIEW_CBMC"
ESBMC_VARIABLE = "APPSEC_REVIEW_ESBMC"
EFFECTIVE_MEMORY_MAX_VARIABLE = "APPSEC_REVIEW_EFFECTIVE_MEMORY_MAX_BYTES"
DEFAULT_SLICE_MEMORY_MAX_PATHS: tuple[Path, ...] = (
    Path("/sys/fs/cgroup/appsecreview.slice/appsecreview-services.slice/memory.max"),
    Path("/sys/fs/cgroup/appsecreview.slice/memory.max"),
)
_MEM_UNIT_FACTORS = {
    "": 1,
    "b": 1,
    "k": 1024,
    "kb": 1024,
    "kib": 1024,
    "m": 1024**2,
    "mb": 1024**2,
    "mib": 1024**2,
    "g": 1024**3,
    "gb": 1024**3,
    "gib": 1024**3,
    "t": 1024**4,
    "tb": 1024**4,
    "tib": 1024**4,
}
_MEM_LIMIT_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([A-Za-z]{0,3})\s*$")
_COMPOSE_DEFAULT_RE = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*):-([^}]*)\}$")


def parse_mem_limit_bytes(raw: str | int | None) -> int | None:
    if raw is None or isinstance(raw, bool):
        return None
    text = str(raw).strip()
    if not text or text.lower() == "max":
        return None
    if text.isdigit():
        val = int(text)
        return val if 0 < val < (1 << 60) else None
    match = _MEM_LIMIT_RE.match(text)
    if match is None:
        return None
    unit = match.group(2).lower()
    factor = _MEM_UNIT_FACTORS.get(unit)
    if factor is None:
        return None
    val = int(float(match.group(1)) * factor)
    return val if 0 < val < (1 << 60) else None


def compose_code_location_mem_limit_bytes(compose_path: Path, values: Mapping[str, str] | None = None) -> int | None:
    """The code-location ``mem_limit``, resolving a ``${NAME:-default}`` reference against ``values``."""
    try:
        lines = Path(compose_path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    in_code_location = False
    code_indent: int | None = None
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if not in_code_location:
            if stripped == "code-location:":
                in_code_location = True
                code_indent = indent
            continue
        if code_indent is not None and indent <= code_indent:
            break
        if stripped.startswith("mem_limit:"):
            _, _, raw_val = stripped.partition(":")
            raw_val = raw_val.split("#", 1)[0].strip().strip("'\"")
            reference = _COMPOSE_DEFAULT_RE.match(raw_val)
            if reference is not None:
                raw_val = (values or {}).get(reference.group(1)) or reference.group(2)
            return parse_mem_limit_bytes(raw_val)
    return None


def resolve_effective_memory_max_bytes(
    *,
    slice_paths: Sequence[Path] = DEFAULT_SLICE_MEMORY_MAX_PATHS,
    compose_path: Path | None = None,
    environ: Mapping[str, str] | None = None,
    environment_file: Path | None = None,
) -> tuple[int | None, str | None]:
    """Read live host systemd slice ``memory.max`` and warn when lower than ``compose.yaml`` ``mem_limit``.

    A per-host ``mem_limit`` follows Compose's precedence: ``environ``, then ``environment_file``.
    """
    slice_candidates: list[tuple[Path, int]] = []
    for spath in slice_paths:
        try:
            raw = Path(spath).read_text(encoding="utf-8").strip()
        except OSError:
            continue
        parsed = parse_mem_limit_bytes(raw)
        if parsed is not None:
            slice_candidates.append((Path(spath), parsed))

    live_slice_bytes = min((val for _, val in slice_candidates), default=None)
    live_slice_path = next((p for p, val in slice_candidates if val == live_slice_bytes), None)
    compose_mem_bytes = (
        compose_code_location_mem_limit_bytes(compose_path, {
            **(read_environment(environment_file)
               if environment_file is not None and environment_file.is_file() else {}),
            **(environ or {}),
        })
        if compose_path is not None
        else None
    )
    env_override = (
        parse_mem_limit_bytes(environ.get(EFFECTIVE_MEMORY_MAX_VARIABLE))
        if environ is not None
        else None
    )

    candidates = [v for v in (live_slice_bytes, compose_mem_bytes, env_override) if v is not None]
    effective_bytes: int | None = None
    if live_slice_bytes is not None or env_override is not None:
        effective_bytes = min(candidates) if candidates else None

    warning: str | None = None
    if (
        live_slice_bytes is not None
        and compose_mem_bytes is not None
        and live_slice_bytes < compose_mem_bytes
    ):
        warning = (
            f"WARNING: live host cgroup {live_slice_path} memory.max is "
            f"{live_slice_bytes} bytes ({live_slice_bytes / 2**30:.2f} GiB), lower than "
            f"compose.yaml code-location mem_limit {compose_mem_bytes} bytes "
            f"({compose_mem_bytes / 2**30:.2f} GiB); exporting "
            f"{EFFECTIVE_MEMORY_MAX_VARIABLE}={effective_bytes}"
        )
    return effective_bytes, warning


def parse_switch_setting(variable: str, raw: str | None) -> bool | None:
    if raw is None:
        return None
    normalized = raw.strip().lower()
    if not normalized:
        return None
    if normalized in {"true", "1"}:
        return True
    if normalized in {"false", "0"}:
        return False
    raise ValueError(f"{variable} must be 'true' or 'false': {raw!r}")


def reject_native_environment() -> None:
    if any(name.startswith("APPSEC_NATIVE_") for name in os.environ):
        raise RuntimeError("Compose cannot execute native configuration; ambient engine fallback is prohibited")


def actual_platform() -> str:
    if os.name == "nt":
        return "windows"
    release = Path("/proc/sys/kernel/osrelease")
    if release.is_file() and "microsoft" in release.read_text(encoding="utf-8").lower():
        return "wsl"
    return "linux"


def project_name(platform: str) -> str:
    if platform not in PLATFORMS:
        raise ValueError(f"unknown deployment platform: {platform}")
    return f"{PROJECT_PREFIX}-{platform}"


def validate_workspace(repository: Path, platform: str) -> None:
    resolved = repository.resolve()
    if platform == "wsl" and not resolved.is_relative_to(Path.home().resolve()):
        raise RuntimeError("WSL deployment must use a checkout under the WSL home directory")
    if platform == "windows" and str(resolved).lower().startswith("\\\\wsl"):
        raise RuntimeError("Windows deployment must use a native Windows checkout")


def read_environment(path: Path) -> dict[str, str]:
    if not path.is_file():
        raise RuntimeError("run deploy/dagster/bin/bootstrap.py first")
    return dict(line.split("=", 1) for line in path.read_text(encoding="utf-8").splitlines()
                if "=" in line and not line.lstrip().startswith("#"))


def deployment_profile(environment: Path) -> str:
    values = read_environment(environment) if environment.is_file() else {}
    profile = os.environ.get("APPSEC_REVIEW_PROFILE") or values.get("APPSEC_REVIEW_PROFILE")
    if not profile:
        profile = "wsollers1-dev" if socket.gethostname().partition(".")[0].casefold() == "wsollers1" else "dev"
    if profile not in RUNTIME_PROFILES:
        raise RuntimeError(f"unknown runtime profile: {profile}")
    return profile


def web_port(environment: Path | None = None, environ: Mapping[str, str] | None = None) -> int:
    """The webserver host port with Compose's precedence: process environment, then ``.env``, then 3000."""
    values = os.environ if environ is None else environ
    raw = values.get(WEB_PORT_VARIABLE)
    if not raw and environment is not None and environment.is_file():
        raw = read_environment(environment).get(WEB_PORT_VARIABLE)
    text = (raw or "").strip()
    if not text:
        return DEFAULT_WEB_PORT
    if not (text.isascii() and text.isdigit()) or not 1 <= int(text) <= 65535:
        raise RuntimeError(f"{WEB_PORT_VARIABLE} must be an integer from 1 to 65535, not {raw!r}")
    return int(text)


def dagster_url(path: str = "", environment: Path | None = None, environ: Mapping[str, str] | None = None) -> str:
    """The local Dagster webserver URL on its configured host port, e.g. ``dagster_url("/graphql")``."""
    return f"http://127.0.0.1:{web_port(environment, environ)}{path}"


def url_or_default(parser: argparse.ArgumentParser, url: str | None, path: str = "") -> str:
    """An explicit ``--url``, otherwise this deployment's webserver URL; an invalid port is a usage error."""
    if url:
        return url
    try:
        return dagster_url(path, Path(__file__).resolve().parents[1] / ".env")
    except RuntimeError as error:
        parser.error(str(error))


def provider_overlay(platform: str, profile: str) -> str:
    if profile in COPILOT_PROFILES:
        return "compose.copilot.yaml"
    return "compose.windows.yaml" if platform == "windows" else "compose.claude.yaml"


def image_target(platform: str, profile: str) -> str:
    """The final, signature-enforcing Dockerfile stage for this host and profile."""
    if profile in COPILOT_PROFILES:
        return "runtime-copilot"
    return "runtime-windows" if platform == "windows" else "runtime"


def image_tag(platform: str, profile: str) -> str:
    """The local build tag; Compose never launches it, only the verified ID it resolves to."""
    suffix = "-copilot" if profile in COPILOT_PROFILES else ""
    return f"appsec-review-dagster:{platform}{suffix}"


def non_launching_environment(environment: Path, environ: dict[str, str] | None = None) -> dict[str, str]:
    """Process environment for a Compose action that never creates containers.

    The recorded verified image (process environment, then ``.env``) is kept; otherwise an unlaunchable
    placeholder satisfies interpolation. Only ``lifecycle.py start``/``reload`` may set a launchable ID.
    """
    values = dict(os.environ if environ is None else environ)
    recorded = read_environment(environment).get(IMAGE_VARIABLE) if environment.is_file() else None
    if not values.get(IMAGE_VARIABLE) and not recorded:
        values[IMAGE_VARIABLE] = UNVERIFIED_IMAGE
    return values


def validate_deployment(repository: Path, environment: Path, platform: str) -> None:
    if platform != actual_platform():
        raise RuntimeError(f"requested {platform}, but this host is {actual_platform()}")
    validate_workspace(repository, platform)
    values = read_environment(environment)
    if values.get("APPSEC_DEPLOYMENT_PLATFORM") != platform or values.get("APPSEC_COMPOSE_PROJECT") != project_name(platform):
        raise RuntimeError("deployment identity does not match this host; run bootstrap.py here")
    web_port(environment)


def reject_other_deployments(platform: str) -> None:
    result = subprocess.run(["docker", "ps", "--format", '{{.Label "com.docker.compose.project"}}'],
                            text=True, capture_output=True, check=True)
    own = project_name(platform)
    active = sorted({line.strip() for line in result.stdout.splitlines()
                     if line.strip() == PROJECT_PREFIX or line.strip().startswith(f"{PROJECT_PREFIX}-")}
                    - {own})
    if active:
        raise RuntimeError(f"stop the other appsec-review deployment first: {', '.join(active)}")
