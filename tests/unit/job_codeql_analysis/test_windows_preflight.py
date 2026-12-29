"""A review is refused before launch when the Windows CodeQL engine cannot take it."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.codeql import windows_preflight
from appsec_review.config.codeql import parse_windows_analysis
from appsec_review.jobs.job_codeql_analysis import job
from appsec_review.runtime.scope import review_scope

ROOT = Path(__file__).resolve().parents[3]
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
    return SimpleNamespace(enabled=True, ram_mb=16384, runtime_user="1000:1000",
                           windows_analysis=parse_windows_analysis({**TABLE, **changes}))


def _check(settings, client):
    return windows_preflight.check(settings, repository_root=ROOT, releases={}, client=client)


def test_enough_memory_reports_where_disk_is_needed() -> None:
    report = _check(_settings(concurrency=2, disk_gb=100), _client(64))
    assert (report["enabled"], report["docker_root"], report["disk_gb"]) == (True, "D:\\docker", 200)


def test_too_little_memory_for_the_configured_containers_is_refused() -> None:
    with pytest.raises(ValueError, match="2 CodeQL container"):
        _check(_settings(concurrency=2), _client(32))


def test_a_review_without_windows_analysis_needs_no_windows_engine() -> None:
    def never(*_):
        raise AssertionError("no Windows engine may be contacted")

    assert _check(_settings(enabled=False), never)["enabled"] is False
    assert _check(None, never)["enabled"] is False


def test_the_job_resolves_the_image_while_target_evidence_hashing_is_guarded(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(job, "_settings", lambda _unit: _settings())
    monkeypatch.setattr(job, "_policy", lambda _unit: SimpleNamespace(releases=SimpleNamespace(values={})))
    unit = SimpleNamespace(job=SimpleNamespace(repository_root=ROOT))
    with review_scope(ROOT, tmp_path, None):
        image = job._windows_image(unit)
    assert image.image_id == TABLE["docker_image_id"]
