"""How the cells of the OWASP assessment, each in its own process, work through the same batches.

A cell that has a seat takes batches of all cells. A batch belongs to the process whose claim file exists; its
record is written before the claim is removed, so no batch is done twice. A claim or a seat whose process is gone
is taken over by another process.
"""
from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
import json
import os
from pathlib import Path
import threading
import time
from typing import Any
from uuid import uuid4

from appsec_review.owasp_workbench.containment import EARLY_STOP_MINIMUM, FailureTally, OwaspAssessmentError, error_text
from appsec_review.owasp_workbench.engine import MAX_OPEN_BATCHES
from appsec_review.runtime import host_sizing
from appsec_review.runtime.oom_guard import is_fail_closed_exception
from appsec_review.runtime.resources import process_identity
from appsec_review.storage import canonical_json
from appsec_review.storage.atomic import timed_fsync
from appsec_review.storage.lock import bounded_file_lock

_TAKEOVER_SECONDS = 30
# How often a waiting cell asks again whether there is room for one more process, and how long a count of the
# working processes stays good.
_ASK_SECONDS = 2.0
_COUNT_SECONDS = 1.0
# How long a cell leaves their share of the batches to planned cells that do not work yet.
_JOIN_SECONDS = 60.0
_PROGRESS_SCHEMA = "appsec-review/owasp-cell-progress/1"
_COUNTS = ("parts", "failed_parts", "batches", "failed_batches")

ACTIVE_LEADERS_LOCK = threading.Lock()
_ACTIVE_LEADERS: set[str] = set()


def atomic_spool_json(path: Path, document: Mapping[str, Any]) -> None:
    payload = canonical_json(document)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f"{path.name}.tmp-{uuid4().hex}.json"
    try:
        with tmp_path.open("wb") as stream:
            stream.write(payload)
            stream.flush()
            timed_fsync(stream.fileno())
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except PermissionError:
        pass
    except OSError:
        return False
    try:
        # A process that ended but that nobody has waited for yet still answers.
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        return stat.rpartition(")")[2].split()[0] not in "ZX"
    except (OSError, IndexError):
        return True


def _create_owned(path: Path, owner: str, owned: Callable[[Path], bool]) -> bool:
    """Create ``path`` with its owner in it; replace it only when its owner is gone, one process at a time."""
    path.parent.mkdir(parents=True, exist_ok=True)

    def create() -> bool:
        # Linked with its content, so nobody ever sees it without an owner.
        named = path.with_name(f"{path.name}.{uuid4().hex}")
        named.write_text(f"{owner}\n", encoding="ascii")
        try:
            os.link(named, path)
            return True
        except FileExistsError:
            return False
        finally:
            named.unlink(missing_ok=True)

    if create():
        return True
    if owned(path):
        return False
    with bounded_file_lock(path.parent.parent / f"{path.parent.name}.takeover.lock", _TAKEOVER_SECONDS):
        if owned(path):
            return False
        path.unlink(missing_ok=True)
        return create()


def claim_batch(claim_path: Path) -> bool:
    """Take one batch for this process; the claim of a process that is gone may be taken over."""
    return _create_owned(claim_path, str(os.getpid()), batch_claimed)


def batch_claimed(claim_path: Path) -> bool:
    try:
        return _pid_alive(int(claim_path.read_text(encoding="ascii")))
    except (OSError, ValueError):
        return False


def _leader_alive_unlocked(lock_path: Path) -> bool:
    try:
        raw = lock_path.read_text(encoding="ascii").strip()
        owner = int(raw.partition(":")[0])
    except (OSError, ValueError):
        return False
    return raw in _ACTIVE_LEADERS if owner == os.getpid() else _pid_alive(owner)


def leader_alive(lock_path: Path) -> bool:
    with ACTIVE_LEADERS_LOCK:
        return _leader_alive_unlocked(lock_path)


def try_acquire_leader(lock_path: Path) -> str | None:
    token = f"{os.getpid()}:{uuid4().hex}"
    with ACTIVE_LEADERS_LOCK:
        if not _create_owned(lock_path, token, _leader_alive_unlocked):
            return None
        _ACTIVE_LEADERS.add(token)
        return token


def release_leader(lock_path: Path, token: str) -> None:
    with ACTIVE_LEADERS_LOCK:
        _ACTIVE_LEADERS.discard(token)
        try:
            if lock_path.read_text(encoding="ascii").strip() == token:
                lock_path.unlink(missing_ok=True)
        except OSError:
            pass


def _seats(spool_dir: Path, count: int) -> list[Path]:
    return [spool_dir / ("leader.lock" if number == 0 else f"leader-{number + 1}.lock") for number in range(count)]


def cells_working(spool_dir: Path, count: int) -> int:
    """How many cells work through the batches of this spool now."""
    return sum(leader_alive(path) for path in _seats(spool_dir, count))


class Team:
    """One cell's view of the cells that share a spool: its seat, their failures and the reason to stop."""

    def __init__(self, spool_dir: Path, cells: int) -> None:
        self._spool_dir, self._cells = spool_dir, cells
        self._folder = spool_dir / "progress"
        self._file = self._folder / f"{os.getpid()}-{uuid4().hex}.json"
        self._tally = FailureTally()
        self._stop: str | None = None
        self._told = False
        self._lock = threading.Lock()
        self._asked_at = self._counted_at = float("-inf")
        self._room = host_sizing.slots("owasp-assessment", host_sizing.ASSESSMENT_PROCESSES, fixed=cells)
        self._working = 1
        self._alone = False
        self._planned_until = time.monotonic() + _JOIN_SECONDS
        # A process that ended before this one started, for example an earlier try of this cell, does not count.
        self._process = process_identity(os.getpid())
        self._ended = {path.name for path in self._others() if self._has_ended(path)}

    # The seat ---------------------------------------------------------------------------------------------

    @contextmanager
    def seat(self, *, alone: bool) -> Iterator[bool]:
        """Whether this cell may work: always when no other does, otherwise when the machine has room for it.

        A cell that must work ``alone`` never joins others.
        """
        self._alone = alone
        taken = self._take_seat(alone)
        try:
            yield taken is not None
        finally:
            if taken is not None:
                release_leader(*taken)
                if callable(close := getattr(self._room, "close", None)):
                    close()

    def _take_seat(self, alone: bool) -> tuple[Path, str] | None:
        working = cells_working(self._spool_dir, self._cells)
        now = time.monotonic()
        if working and (alone or working >= self._cells or now - self._asked_at < _ASK_SECONDS):
            return None
        self._asked_at = now
        # Asked for the first one too: what it is about to use counts when the next cells ask.
        if self._room(working, 1) <= working and working:
            return None
        # Cells that all saw nobody working compete for one seat, so that only one starts without asking for room.
        for path in _seats(self._spool_dir, self._cells if working else 1):
            if (token := try_acquire_leader(path)) is not None:
                return path, token
        self._asked_at = float("-inf")
        return None

    def sharing(self) -> int:
        """How many cells the work is divided among: all planned ones at first, later those that really work.

        A batch is never passed on, so the first cell must not take what belongs to cells that are still starting.
        """
        if self._alone:
            return 1
        with self._lock:
            now = time.monotonic()
            if now < self._planned_until:
                return self._cells
            if now - self._counted_at >= _COUNT_SECONDS:
                self._working, self._counted_at = max(1, cells_working(self._spool_dir, self._cells)), now
            return self._working

    def open_batches(self) -> int:
        """Batches this cell keeps open; several cells together open twice as many as one, as each needs parts."""
        return min(MAX_OPEN_BATCHES, 2 * MAX_OPEN_BATCHES // self.sharing())

    # The failures -----------------------------------------------------------------------------------------

    def _others(self) -> list[Path]:
        try:
            return sorted(path for path in self._folder.glob("*-*.json") if path.name.count(".") == 1
                          and path.name.partition("-")[0].isdigit() and path != self._file)
        except OSError:
            return []

    @staticmethod
    def _has_ended(path: Path) -> bool:
        pid = int(path.name.partition("-")[0])
        try:
            process = json.loads(path.read_text(encoding="utf-8"))["process"]
        except (OSError, ValueError, KeyError, TypeError):
            return True
        return not _pid_alive(pid) or process_identity(pid) != process

    def _write(self) -> None:
        atomic_spool_json(self._file, {"schema": _PROGRESS_SCHEMA, "process": self._process, "stopped": self._stop,
                                       **{name: getattr(self._tally, name) for name in _COUNTS}})

    def add(self, result: Mapping[str, Any]) -> None:
        with self._lock:
            self._tally.add(result)
            self._write()

    def check(self) -> None:
        """Raise when another cell stopped the assessment, or when most of what all cells asked for failed."""
        total = FailureTally()
        with self._lock:
            for name in _COUNTS:
                setattr(total, name, getattr(self._tally, name))
        for path in self._others():
            if path.name in self._ended:
                continue
            try:
                other = json.loads(path.read_text(encoding="utf-8"))
                stopped, counts = other["stopped"], [int(other[name]) for name in _COUNTS]
            except (OSError, ValueError, KeyError, TypeError):
                continue
            if stopped is not None:
                self._told = True
                raise OwaspAssessmentError(f"another cell stopped the assessment: {stopped}")
            for name, count in zip(_COUNTS, counts, strict=True):
                setattr(total, name, getattr(total, name) + count)
        total.check(minimum=EARLY_STOP_MINIMUM)

    def stop(self, error: BaseException) -> None:
        """Tell the other cells about a failure that must stop the job; they carry on after any other."""
        if not self._told and isinstance(error, Exception) and is_fail_closed_exception(error):
            with self._lock:
                self._stop = error_text(error)
                self._write()


class OpenWork:
    """The batches that one cell has not taken yet, in order, and what it has open.

    The largest batches come first, so a cell stops at its share of the questions, not only at a number of batches.
    With nothing open it may always take one, so every batch is taken even if no other cell works.
    """

    def __init__(self, todo: Iterable[int], questions: Mapping[int, int], team: Team | None) -> None:
        self._queue, self._questions, self._team = deque(todo), questions, team
        self._total = sum(questions[pos] for pos in self._queue)
        self._open: dict[int, int] = {}
        self._lock = threading.Lock()

    def take(self) -> int | None:
        """The next batch, or None while the other cells should take it."""
        batches, cells = (self._team.open_batches(), self._team.sharing()) if self._team is not None else (0, 1)
        with self._lock:
            if not self._queue:
                return None
            pos = self._queue[0]
            weight = self._questions[pos]
            if self._team is not None and self._open and (
                    len(self._open) >= batches or weight and sum(self._open.values()) >= self._total / cells):
                return None
            self._queue.popleft()
            self._open[pos] = weight
            return pos

    def done(self, pos: int) -> None:
        with self._lock:
            del self._open[pos]

    def clear(self) -> None:
        with self._lock:
            self._queue.clear()

    def __bool__(self) -> bool:
        return bool(self._queue)
