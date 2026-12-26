"""Check, from inside the code-location container, that the Windows CodeQL engine can take a review.

``review-start`` runs this because only the container has the review's host settings file and the
authenticated Docker contexts.
"""
from __future__ import annotations

import json
import sys
import time

from ..config import load_config
from ..config.codeql import CodeQLAnalysisSettings
from ..container_runtime.windows_codeql_build import _WindowsDockerClient

SCHEMA = "appsec-review/windows-codeql-preflight/1"
HOST_RESERVE_MB = 4096


def check(settings: CodeQLAnalysisSettings | None, *, client=_WindowsDockerClient) -> dict:
    """Return what the review needs and where, or raise when the engine cannot provide it."""
    windows = settings.windows_analysis if settings is not None and settings.enabled else None
    if windows is None or not windows.enabled:
        return {"schema": SCHEMA, "enabled": False}
    docker = client(windows, time.monotonic() + 120)
    docker.verify_daemon_and_image()
    info = json.loads(docker.checked("info", "--format", "{{json .}}"))
    need_mb = windows.concurrency * (settings.ram_mb + windows.memory_overhead_mb) + HOST_RESERVE_MB
    have_mb = int(info["MemTotal"]) // 1024**2
    if have_mb < need_mb:
        raise ValueError(f"the Windows Docker host has {have_mb} MiB of memory; {windows.concurrency} CodeQL "
                         f"container(s) need {need_mb} MiB")
    return {"schema": SCHEMA, "enabled": True, "image": windows.docker_image, "image_id": windows.docker_image_id,
            "docker_root": str(info.get("DockerRootDir") or ""), "disk_gb": windows.disk_gb * windows.concurrency}


def main(argv: list[str]) -> int:
    profile, overlay = argv
    config = load_config(profile=profile, overlay=overlay)
    settings = config.jobs["job_codeql_analysis"].typed_settings
    try:
        print(json.dumps(check(settings), sort_keys=True))
    except (OSError, RuntimeError, ValueError) as error:
        print(f"{type(error).__name__}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
