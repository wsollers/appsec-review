"""What the lookup helper and its workers run for ``tests/test_retrieval_workers.py``.

A module of its own, so that a helper process starts without the imports of the test modules.
"""
from __future__ import annotations

import gc
import os
from pathlib import Path
import signal
import sqlite3
import sys
import threading
import time
from typing import Any

from appsec_review.retrieval import RetrievalCore
from appsec_review.retrieval.worker_process import open_retrieval_core


def nap(_core: Any, seconds: float) -> int:
    time.sleep(seconds)
    return os.getpid()


def die_once(_core: Any, marker: str) -> tuple[int, int]:
    if not Path(marker).exists():
        Path(marker).touch()
        os.kill(os.getpid(), signal.SIGKILL)
    return os.getpid(), os.getppid()


def inherited(core: Any) -> dict[str, Any]:
    gc.unfreeze()
    return {
        "connections": sum(isinstance(item, sqlite3.Connection) for item in gc.get_objects()),
        "pools": len(core._pooled_connection_maps), "generation": core._pool_generation,
        "threads": len(os.listdir("/proc/self/task")), "routes": core._router.profile_count(),
    }


def dying_core(run_root: Path, **options: Any) -> RetrievalCore:
    core = open_retrieval_core(run_root, **options)
    core.find = lambda **_arguments: os.kill(os.getpid(), signal.SIGKILL)  # type: ignore[method-assign]
    return core


def broken_core(run_root: Path, **options: Any) -> RetrievalCore:
    """A core whose helper fails at the first split, until the run holds a file named ``mended``."""
    core = open_retrieval_core(run_root, **options)

    def fork() -> int:
        raise RuntimeError("no split today")

    if not (Path(run_root) / "mended").exists():
        os.fork = fork
    return core


def connected_core(run_root: Path, **options: Any) -> RetrievalCore:
    core = open_retrieval_core(run_root, **options)
    core.left_open = sqlite3.connect(":memory:")  # type: ignore[attr-defined]
    return core


def debug_core(run_root: Path, **options: Any) -> RetrievalCore:
    core = open_retrieval_core(run_root, **options)
    dict.__setitem__(core.indexes, "debug_symbols", dict.__getitem__(core.indexes, "graph"))
    return core


def threaded_core(run_root: Path, **options: Any) -> RetrievalCore:
    threading.Thread(target=time.sleep, args=(60,), daemon=True).start()
    return open_retrieval_core(run_root, **options)


def stuck_core(run_root: Path, **options: Any) -> RetrievalCore:
    time.sleep(3600)
    return open_retrieval_core(run_root, **options)


def restless_core(run_root: Path, **options: Any) -> RetrievalCore:
    vars(sys.modules["__main__"]).update(IDLE_EXIT_S=0.1, EVENT_FLUSH_S=0.1)
    return open_retrieval_core(run_root, **options)
