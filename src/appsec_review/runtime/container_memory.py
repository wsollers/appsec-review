"""What a tool container's memory reached, sampled while it runs and written to the pipeline log.

The kernel's own peak counts cached files, which it drops when memory runs short. Docker reports anonymous
memory and cached files apart, so both are sampled: anonymous memory is what a memory limit must hold. A peak
between two samples is missed. A container that ended before the first sample has no event at all; that means
"not measured", never "used nothing".
"""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager, suppress
import json
from pathlib import Path
import threading
from typing import Any
import urllib.parse

EVENT = "MEMORY_PEAK_MEASURED"
_FIRST_SECONDS = 0.25
_MAX_SECONDS = 5.0


class _Sampler:
    def __init__(self, name: str, docker_socket: Path) -> None:
        self._path = f"/containers/{urllib.parse.quote(name, safe='')}/stats?stream=false&one-shot=true"
        self._socket = docker_socket
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name=f"memory-{name}", daemon=True)
        self.samples = 0
        self.peaks = {"anonymous_bytes": 0, "file_cache_bytes": 0, "memory_peak_bytes": 0}
        self.limit_bytes: int | None = None

    def _sample(self) -> None:
        from appsec_review.container_runtime.executor import _docker_socket_get

        answer = _docker_socket_get(self._socket, self._path, timeout=1.0, max_bytes=1 << 18)
        if answer is None or answer[0] != 200:
            return
        memory = json.loads(answer[1]).get("memory_stats") or {}
        parts = memory.get("stats") or {}
        if not isinstance(parts.get("anon"), int):
            return
        self.samples += 1
        self.limit_bytes = memory.get("limit")
        for name, value in (("anonymous_bytes", parts["anon"]), ("file_cache_bytes", parts.get("file")),
                            ("memory_peak_bytes", memory.get("usage"))):
            if isinstance(value, int):
                self.peaks[name] = max(self.peaks[name], value)

    def _loop(self) -> None:
        delay = _FIRST_SECONDS
        while not self._stop.wait(delay):
            with suppress(Exception):
                self._sample()
            delay = min(delay * 2, _MAX_SECONDS)

    def start(self) -> None:
        self._thread.start()

    def finish(self) -> dict[str, Any] | None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        if not self.samples:
            return None
        return {**self.peaks, "limit_bytes": self.limit_bytes, "samples": self.samples}


@contextmanager
def measured(name: str, label: str, docker_socket: Path | None = None) -> Iterator[None]:
    """Sample one container while the block runs. It never makes the tool's run fail."""
    from appsec_review.container_runtime.executor import _DEFAULT_DOCKER_SOCKET
    from appsec_review.storage.shared import current

    sampler = None
    if current() is not None:
        with suppress(Exception):
            started = _Sampler(name, docker_socket or _DEFAULT_DOCKER_SOCKET)
            started.start()
            sampler = started
    try:
        yield
    finally:
        if sampler is not None:
            with suppress(Exception):
                from appsec_review.runtime.capacity import _write_event

                if (result := sampler.finish()) is not None:
                    _write_event({"container": name, "container_label": label, **result}, event=EVENT)
