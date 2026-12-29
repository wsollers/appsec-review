"""Room on a disk for copies that several processes write at the same time."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.storage import disk_room
from appsec_review.storage.disk_room import DiskRoom, NoDiskRoom

HOLDER = """
import sys
from pathlib import Path
from appsec_review.storage.disk_room import DiskRoom
with DiskRoom(Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3])):
    print("held", flush=True)
    sys.stdin.read()
"""


@pytest.fixture
def disk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """A disk whose free space the test sets, with a short wait between two looks at it."""
    state = SimpleNamespace(free=150, shared=tmp_path / "shared", target=tmp_path / "copies")
    monkeypatch.setattr(disk_room, "WAIT_SECONDS", 0.01)
    monkeypatch.setattr(disk_room.shutil, "disk_usage", lambda _path: SimpleNamespace(free=state.free))
    state.room = lambda needed, waits=None: DiskRoom(state.shared, state.target, needed, waits=waits)
    return state


@pytest.mark.parametrize("ending", ["finished", "killed"])
def test_a_copy_waits_for_another_process_and_starts_when_that_one_is_gone(disk, ending: str) -> None:
    holder = subprocess.Popen([sys.executable, "-c", HOLDER, str(disk.shared), str(disk.target), "100"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    waited = []

    def end_the_other(waiting) -> None:
        waited.append(waiting)
        if ending == "killed":
            holder.kill()
        holder.communicate(timeout=8)

    try:
        assert holder.stdout.readline() == "held\n"
        with disk.room(100, end_the_other):
            pass
    finally:
        holder.kill()
        holder.wait(timeout=8)
    assert waited == [{"needed_bytes": 100, "free_bytes": 150, "copies_under_way": 1, "bytes_still_to_write": 100}]
    assert [path.name for path in disk.shared.rglob("*") if path.is_file()] == ["reserve.gate"]


def test_a_copy_is_refused_only_when_it_does_not_fit_on_the_disk_without_the_others(disk) -> None:
    with disk.room(100):
        with pytest.raises(NoDiskRoom) as refused, disk.room(251):
            pass
    assert (refused.value.needed, refused.value.free) == (251, 150)
    with pytest.raises(NoDiskRoom), disk.room(151):
        pass
    with disk.room(150):
        pass


def test_a_finished_copy_is_not_counted_a_second_time(disk) -> None:
    with disk.room(100) as first:
        first.wrote(100)
        disk.free -= 100
        with disk.room(50, lambda _waiting: pytest.fail("the bytes of the first copy are already off the free space")):
            pass


def test_room_that_could_not_be_recorded_is_given_back(disk, monkeypatch: pytest.MonkeyPatch) -> None:
    with monkeypatch.context() as full:
        full.setattr(disk_room, "atomic_json", lambda *_args: (_ for _ in ()).throw(OSError("no space left")))
        with pytest.raises(OSError, match="no space left"), disk.room(100):
            pass
    with disk.room(150, lambda _waiting: pytest.fail("the failed reservation still holds room")):
        pass
