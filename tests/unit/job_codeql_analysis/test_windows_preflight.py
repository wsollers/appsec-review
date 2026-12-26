"""A review is refused before launch when the Windows CodeQL engine cannot take it."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from appsec_review.codeql import windows_preflight
from appsec_review.config.codeql import parse_windows_analysis

TABLE = {"enabled": True, "docker_context": "windows-codeql", "docker_network": "offline",
         "docker_image": "codeql-windows:1", "docker_image_id": "sha256:" + "a" * 64}


def _client(memory_gb: int):
    class Client:
        def __init__(self, settings, deadline):
            assert settings.docker_context == "windows-codeql"

        def verify_daemon_and_image(self):
            return TABLE["docker_image_id"]

        def checked(self, *args):
            return json.dumps({"MemTotal": memory_gb * 1024**3, "DockerRootDir": "D:\\docker"}).encode()

    return Client


def _settings(**changes):
    return SimpleNamespace(enabled=True, ram_mb=16384, windows_analysis=parse_windows_analysis({**TABLE, **changes}))


def test_enough_memory_reports_where_disk_is_needed() -> None:
    report = windows_preflight.check(_settings(concurrency=2, disk_gb=100), client=_client(64))
    assert (report["enabled"], report["docker_root"], report["disk_gb"]) == (True, "D:\\docker", 200)


def test_too_little_memory_for_the_configured_containers_is_refused() -> None:
    with pytest.raises(ValueError, match="2 CodeQL container"):
        windows_preflight.check(_settings(concurrency=2), client=_client(32))


def test_a_review_without_windows_analysis_needs_no_windows_engine() -> None:
    def never(*_):
        raise AssertionError("no Windows engine may be contacted")

    assert windows_preflight.check(_settings(enabled=False), client=never)["enabled"] is False
    assert windows_preflight.check(None, client=never)["enabled"] is False
