"""Free space of the drive that holds the machine's own disk image."""
from __future__ import annotations

from pathlib import Path
import threading
from types import SimpleNamespace

import pytest

from appsec_review.storage import HostDisk, host_disk


def test_the_room_is_the_free_space_of_the_drive_without_what_stays_free(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(host_disk.shutil, "disk_usage", lambda path: SimpleNamespace(free=len(str(path)) * 10))
    assert HostDisk(Path("/drive"), 15).room() == 45
    assert HostDisk(Path("/drive"), 70).room() == -10


def test_a_drive_that_does_not_answer_is_unknown_and_asked_once_until_it_does(monkeypatch: pytest.MonkeyPatch) -> None:
    answers, asked, reasons = threading.Event(), [], []

    def usage(path: Path) -> SimpleNamespace:
        asked.append(path)
        assert answers.wait(timeout=8)
        return SimpleNamespace(free=100)

    monkeypatch.setattr(host_disk.shutil, "disk_usage", usage)
    monkeypatch.setattr(host_disk, "ANSWER_SECONDS", 0.05)
    drive = HostDisk(Path("/drive"), 0, unknown=reasons.append)
    assert [drive.room(), drive.room()] == [None, None]
    assert len(asked) == 1 and reasons == ["the drive did not answer within 0.05 seconds"]
    answers.set()
    drive._question.result(timeout=8)
    monkeypatch.setattr(host_disk, "ANSWER_SECONDS", 8)
    assert drive.room() == 100


def test_a_folder_that_is_not_there_is_unknown(tmp_path: Path) -> None:
    reasons: list[str] = []
    assert HostDisk(tmp_path / "missing", 0, unknown=reasons.append).room() is None
    assert reasons == ["No such file or directory"]
