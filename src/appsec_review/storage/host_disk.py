"""Free space of the drive that holds this machine's own disk image.

The Linux disk of WSL is one image file on a Windows drive. The image grows when blocks are written that it did
not have before, and it does not shrink when files are deleted, so the drive can fill up while Linux still
reports plenty of free space.

A container cannot see that by itself: ``statvfs`` on any of its own folders describes the Linux disk. It learns
the drive's numbers from an empty folder on that drive, mounted read-only (``deploy/dagster/compose.host-disk.yaml``):
``statvfs`` on such a mount is answered by Windows and returns the drive's free space.
"""
from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import Future, wait
from pathlib import Path
import shutil
import threading

#: A healthy drive answers in about a millisecond. A drive that is gone can block the call for good.
ANSWER_SECONDS = 3.0


class HostDisk:
    """What may still be written to the drive of ``folder`` when ``keep_free`` bytes of it stay free.

    ``unknown`` is called with the reason when the drive stops giving an answer, once until it gives one again.
    """

    def __init__(self, folder: Path, keep_free: int, *, unknown: Callable[[str], None] | None = None) -> None:
        self._folder, self._keep_free, self._unknown = Path(folder), keep_free, unknown
        self._asking = threading.Lock()
        self._question: Future[int] | None = None
        self._told = False

    def room(self) -> int | None:
        """The bytes there is room for (negative below the limit), or ``None`` when the drive does not say."""
        with self._asking:
            if self._question is not None and not self._question.done():
                return self._no_answer("the drive has not answered an earlier question")
            question: Future[int] = Future()
            self._question = question
            # A blocked call cannot be cancelled. It keeps this one thread, which does not hold up the process's end.
            threading.Thread(target=self._ask, args=(question,), name="host-disk-room", daemon=True).start()
            if not wait([question], timeout=ANSWER_SECONDS).done:
                return self._no_answer(f"the drive did not answer within {ANSWER_SECONDS:g} seconds")
            if (error := question.exception()) is not None:
                return self._no_answer(getattr(error, "strerror", None) or type(error).__name__)
            self._told = False
            return question.result() - self._keep_free

    def _ask(self, question: Future[int]) -> None:
        try:
            question.set_result(shutil.disk_usage(self._folder).free)
        except Exception as exc:
            question.set_exception(exc)

    def _no_answer(self, reason: str) -> None:
        if not self._told and self._unknown is not None:
            self._unknown(reason)
        self._told = True
