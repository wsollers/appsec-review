"""Copies of an accepted build workspace that one finding after another uses."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import threading
from types import SimpleNamespace

import pytest

from appsec_review.config.host_disk import HostDiskSettings
from appsec_review.jobs.job_poc_generation import copies as copies_module
from appsec_review.jobs.job_poc_generation.buildctx import CopyDoesNotFit, accepted_tree, copy_accepted
from appsec_review.jobs.job_poc_generation.copies import WorkspaceCopies
from appsec_review.review.models import IntegrityError
from appsec_review.storage import disk_room

FILES = {"src/a.c": "int a;\n", "src/b.h": "int b;\n", "build/gen/config.h": "#define C 1\n"}
PATCHED = "src/a.c"
USER = "1000:1000"


class Step:
    """One run folder with an accepted workspace, the copies of a step in it, and what the step reported."""

    def __init__(self, root: Path) -> None:
        self.runs, self.unit = root / "runs", root / "runs" / "run-1" / "unit"
        self.workspace, self.metadata = root / "runs" / "run-1" / "accepted", root / "metadata"
        for name, text in FILES.items():
            (self.workspace / name).parent.mkdir(parents=True, exist_ok=True)
            (self.workspace / name).write_text(text)
        self.events: list[tuple[str, dict]] = []
        self.host = None
        self.made = 0

    def write(self, name: str, **fields: object) -> None:
        self.events.append((name, fields))

    def named(self, name: str) -> list[dict]:
        return [fields for event, fields in self.events if event == name]

    def tree(self):
        return accepted_tree(self.workspace, {
            name: hashlib.sha256(text.encode()).hexdigest() for name, text in FILES.items()})

    def copies(self, unit: Path | None = None) -> WorkspaceCopies:
        return WorkspaceCopies(metadata_root=self.metadata, runs_root=self.runs, unit_root=unit or self.unit,
                               events=self, host=self.host)

    def finding(self, pool: WorkspaceCopies, name: str, during=lambda copy: None, *, tree=None, compared=False,
                give_back=True) -> dict[str, bytes]:
        """One finding's work: get two copies, patch one, "compile" (``during``), check, give the copies back."""
        tree = tree or self.tree()
        plain, patched = self.unit / name / "baseline", self.unit / name / "patched"
        with pool.lease(name, tree, self.unit / name, (plain, patched), user=USER) as lease:
            def make() -> None:
                self.made += 1
                for target in (plain, patched):
                    target.mkdir(parents=True)
                copy_accepted(tree, plain, patched)

            try:
                lease.fill(make, {patched: (PATCHED,)})
                seen = {path.relative_to(patched).as_posix(): path.read_bytes()
                        for path in patched.rglob("*") if not path.is_dir()}
                (patched / PATCHED).write_text(f"int patched_by_{name};\n")
                during(patched)
                if give_back:
                    lease.give_back(compared=compared)
            finally:
                shutil.rmtree(self.unit / name, ignore_errors=True)
        return seen

    def left(self) -> list[str]:
        """Every file below the step's folder and every record of disk room."""
        return sorted(str(path) for folder in (self.unit, self.metadata) if folder.exists()
                      for path in folder.rglob("*") if path.is_file() and path.name != disk_room.GATE)


@pytest.fixture
def step(tmp_path: Path) -> Step:
    return Step(tmp_path)


def test_ten_findings_one_after_another_write_one_set_of_copies_and_all_see_the_accepted_bytes(step: Step) -> None:
    with step.copies() as pool:
        seen = [step.finding(pool, f"finding-{index}", compared=index % 2 == 0) for index in range(10)]
    assert seen == [{name: text.encode() for name, text in FILES.items()}] * 10
    assert step.made == 1
    assert step.events == [("WORKSPACE_COPIES_REMOVED", {"written": 1, "reused": 9, "discarded": 0})]
    assert step.left() == []


def _same_size_and_time(copy: Path) -> None:
    path = copy / "src/b.h"
    before = path.stat()
    path.write_text("int B;\n")
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))


def _replaced_by_link(copy: Path) -> None:
    (copy / "src/b.h").unlink()
    (copy / "src/b.h").symlink_to("a.c")


LEFTOVERS = {
    "extra file": lambda copy: (copy / "build/a.o").write_bytes(b"object"),
    "hidden empty folder": lambda copy: (copy / "build/.cache").mkdir(),
    "deleted file": lambda copy: (copy / "src/b.h").unlink(),
    "changed byte, same size and time": _same_size_and_time,
    "file mode": lambda copy: (copy / "src/b.h").chmod(0o777),
    "folder mode": lambda copy: (copy / "build").chmod(0o1777),
    "file replaced by a link": _replaced_by_link,
    "extra link to a file": lambda copy: os.link(copy / "src/b.h", copy.parent / "elsewhere.h"),
    "file time": lambda copy: os.utime(copy / "src/b.h", (1, 1)),
    "attribute": lambda copy: os.setxattr(copy / "src/b.h", "user.note", b"seen"),
    "patched file replaced": lambda copy: ((copy / PATCHED).unlink(), (copy / PATCHED).write_text("int a;\n")),
}


@pytest.mark.parametrize("leftover", sorted(LEFTOVERS))
def test_a_copy_with_any_trace_of_a_finding_is_deleted_and_not_used_again(step: Step, leftover: str) -> None:
    with step.copies() as pool:
        step.finding(pool, "first", LEFTOVERS[leftover])
        assert [row["claim_id"] for row in step.named("WORKSPACE_COPY_DISCARDED")] == ["first"]
        assert step.left() == [], "the copies are gone before the next finding starts"
        assert step.finding(pool, "second") == {name: text.encode() for name, text in FILES.items()}
    assert step.made == 2
    assert step.named("WORKSPACE_COPIES_REMOVED") == [{"written": 2, "reused": 0, "discarded": 1}]


def test_a_copy_changed_while_nobody_used_it_is_written_again(step: Step) -> None:
    with step.copies() as pool:
        step.finding(pool, "first")
        [kept] = step.unit.glob("workspace-copies/*/1/src/b.h")
        kept.write_text("int B;\n")
        assert step.finding(pool, "second") == {name: text.encode() for name, text in FILES.items()}
    assert step.made == 2


def test_an_accepted_file_changed_between_two_findings_is_reported_as_with_fresh_copies(step: Step) -> None:
    tree = step.tree()
    with step.copies() as pool:
        step.finding(pool, "first", tree=tree)
        _same_size_and_time(step.workspace)
        with pytest.raises(IntegrityError, match="src/b.h"):
            step.finding(pool, "second", tree=tree)
    assert step.left() == []


def test_copies_of_another_build_replace_the_kept_ones(step: Step, tmp_path: Path) -> None:
    other = Step(tmp_path / "other").tree()
    kept_meanwhile: list[Path] = []
    with step.copies() as pool:
        step.finding(pool, "first")
        step.finding(pool, "second", lambda _copy: kept_meanwhile.extend(step.unit.glob("workspace-copies/*/*")),
                     tree=other)
    assert step.made == 2 and kept_meanwhile == []


@pytest.mark.parametrize("ending", [KeyboardInterrupt, RuntimeError])
def test_a_cancelled_step_leaves_no_copy_behind(step: Step, ending: type[BaseException]) -> None:
    both = threading.Barrier(2)

    def cancelled(_copy: Path) -> None:
        assert len(list(step.unit.glob("workspace-copies/*/*"))) == 2, "the other set is kept at this moment"
        raise ending

    with pytest.raises(ending), step.copies() as pool:
        with ThreadPoolExecutor(2) as workers:
            for done in [workers.submit(step.finding, pool, name, lambda _copy: both.wait(timeout=8))
                         for name in ("first", "second")]:
                done.result(timeout=9)
        step.finding(pool, "third", cancelled)
    assert step.left() == []


KILLED = """
import sys
from pathlib import Path
from tests.unit.job_poc_generation.test_workspace_copies import Step
step, ready = Step(Path(sys.argv[1])), lambda *_: (print("ready", flush=True), sys.stdin.read())
with step.copies() as pool:
    if sys.argv[2] == "kept":
        step.finding(pool, "first")
        ready()
    step.finding(pool, "first", ready)
"""


@pytest.mark.parametrize("state", ["in use", "kept"])
def test_the_next_start_removes_the_copies_of_a_killed_job(step: Step, tmp_path: Path, state: str) -> None:
    holder = subprocess.Popen([sys.executable, "-c", KILLED, str(tmp_path), state], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True, cwd=Path(__file__).parents[3])
    next_attempt = step.runs / "run-1" / "next-attempt"
    try:
        assert holder.stdout.readline() == "ready\n"
        with step.copies(next_attempt):
            assert len([path for path in step.left() if path.endswith("b.h")]) == 2, "its holder still lives"
        assert step.events == []
        holder.send_signal(signal.SIGKILL)
        holder.wait(timeout=8)
        with step.copies(next_attempt):
            assert step.left() == []
    finally:
        holder.kill()
        holder.communicate(timeout=8)
    assert step.events == [("WORKSPACE_COPY_LEFTOVERS_REMOVED", {"folders": 1})]


class Drive:
    def __init__(self, *rooms: int | None) -> None:
        self.rooms = list(rooms)

    def room(self) -> int | None:
        return self.rooms.pop(0) if len(self.rooms) > 1 else self.rooms[0]


@pytest.mark.parametrize("room", [0, None], ids=["full", "unanswered"])
@pytest.mark.parametrize("give_back", [True, False], ids=["given back", "deleted"])
def test_findings_go_on_one_at_a_time_when_the_host_drive_has_no_room(
        step: Step, monkeypatch: pytest.MonkeyPatch, room: int | None, give_back: bool) -> None:
    monkeypatch.setattr(copies_module, "WAIT_SECONDS", 0.02)
    step.host = Drive(room)
    at_work, most, lock = 0, 0, threading.Lock()

    def during(_copy: Path) -> None:
        nonlocal at_work, most
        with lock:
            at_work += 1
            most = max(most, at_work)
        threading.Event().wait(0.05)
        with lock:
            at_work -= 1

    with step.copies() as pool, ThreadPoolExecutor(4) as workers:
        done = list(workers.map(lambda index: step.finding(pool, f"finding-{index}", during, give_back=give_back),
                                range(6)))
    assert len(done) == 6 and most == 1
    assert step.made == (1 if give_back else 6)
    waits = step.named("WORKSPACE_COPY_WAITS_FOR_DISK")
    assert waits and all(row["host_room_bytes"] == room for row in waits)
    assert step.left() == []


def test_a_waiting_finding_starts_when_the_host_drive_has_room_again(
        step: Step, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(copies_module, "WAIT_SECONDS", 0.02)
    step.host = Drive(0, 0, 10**9)
    both = threading.Barrier(2)
    with step.copies() as pool, ThreadPoolExecutor(2) as workers:
        for done in [workers.submit(step.finding, pool, name, lambda _copy: both.wait(timeout=8))
                     for name in ("first", "second")]:
            done.result(timeout=9)
    assert len(step.named("WORKSPACE_COPY_WAITS_FOR_DISK")) == 1


def test_kept_copies_are_used_again_without_waiting_for_the_host_drive(step: Step) -> None:
    step.host = Drive(10**9, 0)         # full as soon as the second set has its room
    both = threading.Barrier(2)
    with step.copies() as pool, ThreadPoolExecutor(2) as workers:
        for names in (("first", "second"), ("third", "fourth")):
            for done in [workers.submit(step.finding, pool, name, lambda _copy: both.wait(timeout=4))
                         for name in names]:
                done.result(timeout=4.5)
    assert step.made == 2
    assert step.named("WORKSPACE_COPY_WAITS_FOR_DISK") == []


def test_a_finding_whose_copies_never_fit_is_refused_and_the_kept_copies_stay(
        step: Step, monkeypatch: pytest.MonkeyPatch) -> None:
    tree = step.tree()
    with step.copies() as pool:
        step.finding(pool, "first", tree=tree)
        monkeypatch.setattr(disk_room.shutil, "disk_usage", lambda _path: SimpleNamespace(free=tree.total))
        folder = step.unit / "second"
        with pytest.raises(CopyDoesNotFit), pool.lease(
                "second", tree, folder, (folder / "a", folder / "b"), user=USER, extra=2):
            pass
        step.finding(pool, "third", tree=tree)
    assert step.made == 1


def test_a_configured_drive_that_cannot_be_read_is_reported_by_name(
        step: Step, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(copies_module, "WAIT_SECONDS", 0.02)
    folder, waits, write = str(tmp_path / "not-mounted"), threading.Event(), step.write

    def report(name: str, **fields: object) -> None:
        write(name, **fields)
        if name == "WORKSPACE_COPY_WAITS_FOR_DISK":
            waits.set()

    monkeypatch.setattr(step, "write", report)
    unit = SimpleNamespace(unit_root=step.unit, job=SimpleNamespace(
        config=SimpleNamespace(host_disk=HostDiskSettings(folder, 1)), events=step, metadata_root=step.metadata,
        run_root=step.runs / "run-1"))
    others = []
    with WorkspaceCopies.of(unit) as pool, ThreadPoolExecutor(1) as workers:
        def during(_copy: Path) -> None:
            assert step.named("HOST_DISK_ROOM_UNKNOWN") == []       # alone, it does not matter
            others.append(workers.submit(step.finding, pool, "second"))
            assert waits.wait(timeout=8)

        step.finding(pool, "first", during)
        others[0].result(timeout=8)
    assert step.named("HOST_DISK_ROOM_UNKNOWN") == [{"folder": folder, "reason": "No such file or directory"}]
