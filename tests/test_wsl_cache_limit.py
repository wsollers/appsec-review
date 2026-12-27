"""The WSL cache limiter: installation, and one pass of its loop against a fake kernel and a fake Windows."""

from __future__ import annotations

from pathlib import Path
import subprocess

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "configure-wsl-cache-limit.sh"
GIB = 1024 * 1024
RECLAIM = "sys/fs/cgroup/memory.reclaim"
DROP = "proc/sys/vm/drop_caches"


def _configure(root: Path, limit: str, *options: str) -> subprocess.CompletedProcess[str]:
    (root / "env").write_text(f"APPSEC_REVIEW_WSL_CACHE_LIMIT={limit}\n")
    (root / "units").mkdir(exist_ok=True)
    return subprocess.run(["bash", str(SCRIPT), "--unit-dir", str(root / "units"), "--env-file", str(root / "env"),
                           *options], capture_output=True, text=True, timeout=10)


def _one_pass(root: Path, *, cached_gib: int, windows: str, reclaim: str = "works", shared_gib: int = 0):
    """Run the installed loop once; return the bytes it asked to reclaim, whether it dropped all, and its pause."""
    assert _configure(root, "4G").returncode == 0
    for name in ("proc/sys/vm", "sys/fs/cgroup", "windows"):
        (root / name).mkdir(parents=True)
    (root / "proc/meminfo").write_text(f"MemTotal: 9 kB\nCached: {cached_gib * GIB} kB\nShmem: {shared_gib * GIB} kB\n")
    (root / DROP).write_text("")
    if reclaim == "works":
        (root / RECLAIM).write_text("")
    elif reclaim == "fails":
        (root / RECLAIM).symlink_to("/dev/full")
    powershell = root / "powershell"
    powershell.write_text(f"#!/bin/sh\ntouch {root}/asked\n{windows}\n")
    powershell.chmod(0o755)
    loop = (root / "units/appsecreview-cache-limit.sh").read_text()
    for real, fake in (("/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe", powershell),
                       ("/mnt/c/Windows", root / "windows"), ("/sys/fs/cgroup", root / "sys/fs/cgroup"),
                       ("/proc/sys/vm", root / "proc/sys/vm"), ("/proc/meminfo", root / "proc/meminfo"),
                       ('sleep "$pause"', 'echo "$pause"; exit')):
        assert real in loop
        loop = loop.replace(real, str(fake))
    done = subprocess.run(["sh", "-c", loop], capture_output=True, text=True, timeout=10, check=True)
    asked = (root / RECLAIM).read_text() if reclaim == "works" else ""
    return int(asked or 0), (root / DROP).read_text() == "1\n", int(done.stdout)


@pytest.mark.parametrize("windows", ["printf 'needed\\r\\n'", "exit 1", "echo unexpected"])
def test_only_the_excess_is_reclaimed_unless_windows_has_memory_to_spare(tmp_path, windows):
    assert _one_pass(tmp_path, cached_gib=7, windows=windows) == (3 * GIB * 1024, False, 10)


@pytest.mark.parametrize("answer, pause", [("spare", 30), ("watch", 10)])
def test_the_cache_stays_while_windows_has_memory_to_spare(tmp_path, answer, pause):
    assert _one_pass(tmp_path, cached_gib=7, windows=f"printf '{answer}\\r\\n'") == (0, False, pause)


@pytest.mark.parametrize("sizes", [{"cached_gib": 4}, {"cached_gib": 7, "shared_gib": 3}])
def test_windows_is_not_asked_while_the_cache_is_within_the_limit(tmp_path, sizes):
    assert _one_pass(tmp_path, windows="echo needed", **sizes) == (0, False, 10)
    assert not (tmp_path / "asked").exists()


@pytest.mark.parametrize("reclaim", ["missing", "fails"])
def test_the_whole_cache_is_dropped_when_the_kernel_cannot_reclaim_a_part(tmp_path, reclaim):
    assert _one_pass(tmp_path, cached_gib=7, windows="echo needed", reclaim=reclaim) == (0, True, 10)


def test_installation_is_checked_updated_and_removed(tmp_path):
    assert _configure(tmp_path, "12G", "--check").returncode == 1
    assert _configure(tmp_path, "12G").stdout.startswith("updated:")
    assert _configure(tmp_path, "12G", "--check").returncode == 0
    loop = tmp_path / "units/appsecreview-cache-limit.sh"
    assert f"ExecStart=/bin/sh {loop}\n" in (tmp_path / "units/appsecreview-cache-limit.service").read_text()
    loop.write_text(loop.read_text() + "\n")
    assert _configure(tmp_path, "12G", "--check").returncode == 1
    assert _configure(tmp_path, "").stdout.startswith("removed:")
    assert list((tmp_path / "units").iterdir()) == []
    assert _configure(tmp_path, "12").returncode == 2
