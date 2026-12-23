"""How many Lean containers may run at once. No container is started here."""

from __future__ import annotations

import fcntl
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest
import yaml

from appsec_review.lean.extract import library
from appsec_review.lean.runner import LeanCommandOutcome, LeanContainerRunner
from appsec_review.runtime.oom_guard import MemorySnapshot

ROOT = Path(__file__).resolve().parents[3]
GB = 1024**3
SOON = 8.0
A_WHILE = 0.3
HOLD = "from appsec_review.lean.extract import library as l; from pathlib import Path; import sys, time\n" \
       "l.LOCK = Path(sys.argv[1]); l.SPARE_BYTES = int(sys.argv[2]); l.CONTAINER_GROUP = l.LOCK.parent / 'group'\n" \
       "with l.lean_lock():\n    print('held', flush=True); time.sleep(60)\n"


class Holder:
    """A thread that takes a slot and keeps it until it is told to stop."""

    def __init__(self) -> None:
        self.held, self.stop = threading.Event(), threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        with library.lean_lock():
            self.held.set()
            self.stop.wait(60)

    def holds(self, seconds: float = SOON) -> bool:
        return self.held.wait(seconds)

    def release(self) -> None:
        self.stop.set()
        self.thread.join(SOON)
        assert not self.thread.is_alive()


class Host:
    """The lock files and the available memory of a pretended host."""

    def __init__(self, folder: Path) -> None:
        self.first, self.second = folder / "lean.lock", folder / "lean-2.lock"
        self.available: int | None = library.SPARE_BYTES
        self.group = folder / "group"
        self.holders: list[Holder] = []

    def holder(self) -> Holder:
        self.holders.append(Holder())
        return self.holders[-1]

    def limit_containers(self, limit: int | str, used: int, cache: int) -> None:
        self.group.mkdir(exist_ok=True)
        files = {"memory.max": f"{limit}\n", "memory.current": f"{used}\n",
                 "memory.stat": f"anon {used - cache}\nfile {cache}\ninactive_file {cache - 1}\nactive_file 1\n"}
        for name, text in files.items():
            (self.group / "new").write_text(text)
            (self.group / "new").replace(self.group / name)

    def waiting(self) -> int:
        """How many wait for the first file in the kernel's queue."""
        inode = f":{self.first.stat().st_ino} "
        return sum("->" in line and inode in line for line in Path("/proc/locks").read_text().splitlines())


def soon(condition: Callable[[], bool]) -> bool:
    end = time.monotonic() + SOON
    while not condition():
        if time.monotonic() > end:
            return False
        time.sleep(0.01)
    return True


def is_free(path: Path) -> bool:
    with path.open("a") as file:
        return library._locked(file)


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Host]:
    made = Host(tmp_path)
    monkeypatch.setattr(library, "LOCK", made.first)
    monkeypatch.setattr(library, "CONTAINER_GROUP", made.group)
    monkeypatch.setattr(library, "POLL_SECONDS", 0.02)
    monkeypatch.setattr(library, "sample_memory_telemetry", lambda: MemorySnapshot(mem_available_bytes=made.available))
    monkeypatch.delenv(library.CONTAINERS_ENVIRONMENT, raising=False)
    yield made
    for holder in made.holders:
        holder.stop.set()
    for holder in made.holders:
        holder.thread.join(SOON)


@pytest.mark.parametrize("leaves", [0, 1])
def test_two_run_at_once_and_a_third_gets_whichever_slot_is_free_first(host: Host, leaves: int) -> None:
    running = [host.holder(), host.holder()]
    assert all(holder.holds() for holder in running)
    third = host.holder()
    assert not third.holds(A_WHILE)
    running[leaves].release()
    assert third.holds() and not running[1 - leaves].stop.is_set()
    assert not is_free(host.first) and not is_free(host.second)


@pytest.mark.parametrize("available", [library.SPARE_BYTES - 1, None])
def test_the_second_slot_waits_for_memory(host: Host, available: int | None) -> None:
    host.available = available
    assert host.holder().holds()
    other = host.holder()
    assert not other.holds(A_WHILE)
    host.available = library.SPARE_BYTES
    assert other.holds() and not is_free(host.second)


def test_the_second_slot_waits_for_memory_in_the_group_of_the_containers(host: Host) -> None:
    host.limit_containers(limit=10 * GB, used=8 * GB, cache=4 * GB - 1)
    assert host.holder().holds()
    other = host.holder()
    assert not other.holds(A_WHILE)
    host.limit_containers(limit=10 * GB, used=8 * GB, cache=4 * GB)
    assert other.holds() and not is_free(host.second)


def test_room_in_the_group_does_not_replace_memory_of_the_host(host: Host) -> None:
    host.limit_containers(limit=10 * GB, used=GB, cache=GB)
    host.available = library.SPARE_BYTES - 1
    assert host.holder().holds() and not host.holder().holds(A_WHILE)


@pytest.mark.parametrize("missing", ["limit", "memory.max", "memory.current", "memory.stat"])
def test_a_group_without_a_limit_or_a_file_leaves_the_check_of_the_host(host: Host, missing: str) -> None:
    host.limit_containers(limit="max" if missing == "limit" else 10 * GB, used=9 * GB, cache=GB)
    if missing != "limit":
        (host.group / missing).unlink()
    assert host.holder().holds() and host.holder().holds()


def test_with_little_memory_the_next_gets_the_first_slot(host: Host) -> None:
    host.available = 0
    running = host.holder()
    assert running.holds()
    other = host.holder()
    assert not other.holds(A_WHILE)
    running.release()
    assert other.holds() and is_free(host.second)


def test_one_slot_is_the_lock_as_it_was(host: Host, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(library.CONTAINERS_ENVIRONMENT, "1")
    running = host.holder()
    assert running.holds()
    other = host.holder()
    assert not other.holds(A_WHILE)
    running.release()
    assert other.holds() and not host.second.exists()


@pytest.mark.parametrize("value", ["0", "-1", "two"])
def test_a_wrong_number_of_slots_is_refused(host: Host, monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv(library.CONTAINERS_ENVIRONMENT, value)
    with pytest.raises(ValueError, match=library.CONTAINERS_ENVIRONMENT), library.lean_lock():
        pass


def test_scripts_that_wait_for_the_first_file_do_not_push_in(host: Host) -> None:
    """They wait inside the kernel and get the file at once, so one that only tried again would never get it."""
    host.available = 0
    with host.first.open("a") as script:
        fcntl.flock(script, fcntl.LOCK_EX)
        ours = host.holder()
        assert soon(lambda: host.waiting() == 1)
        later = subprocess.Popen(["flock", str(host.first), "sleep", "60"])
        try:
            assert soon(lambda: host.waiting() == 2)
            fcntl.flock(script, fcntl.LOCK_UN)
            assert ours.holds() and later.poll() is None
        finally:
            later.kill()
            later.wait()


def test_a_script_that_holds_the_first_file_leaves_the_second(host: Host) -> None:
    with host.first.open("a") as script:
        fcntl.flock(script, fcntl.LOCK_EX)
        assert host.holder().holds() and not is_free(host.second)


@pytest.mark.parametrize("held", ["first", "second"])
def test_a_killed_process_frees_its_slot(host: Host, held: str) -> None:
    before = [host.holder()] if held == "second" else []
    assert all(holder.holds() for holder in before)
    with process(host, spare=0) as other:
        assert other.stdout is not None and other.stdout.readline() == b"held\n"
        assert not is_free(getattr(host, held))
        other.kill()
        other.wait()
        assert soon(lambda: is_free(getattr(host, held)))


def test_a_process_killed_while_it_waits_takes_nothing(host: Host) -> None:
    running = host.holder()
    assert running.holds()
    with process(host, spare=1 << 60) as other:
        assert soon(lambda: host.waiting() == 1)
        other.kill()
        output, _ = other.communicate(timeout=SOON)  # Whoever reads the output is not kept waiting.
        assert output == b""
    running.release()
    assert soon(lambda: is_free(host.first))


def process(host: Host, spare: int) -> subprocess.Popen[bytes]:
    environment = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    return subprocess.Popen([sys.executable, "-c", HOLD, str(host.first), str(spare)], stdout=subprocess.PIPE,
                            env=environment)


def test_the_stack_passes_the_number_of_slots_on() -> None:
    stack = yaml.safe_load((ROOT / "deploy" / "dagster" / "compose.yaml").read_text(encoding="utf-8"))
    passed = stack["services"]["code-location"]["environment"][library.CONTAINERS_ENVIRONMENT]
    assert passed == f"${{{library.CONTAINERS_ENVIRONMENT}:-{library.DEFAULT_CONTAINERS}}}"


class Turns:
    """A build in which each command takes a given time, by a clock of its own."""

    def __init__(self, folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.now, self.takes, self.status, self.started = 0.0, 0.0, "succeeded", 0
        monkeypatch.setattr(library, "time", SimpleNamespace(monotonic=lambda: self.now))
        monkeypatch.setattr(library, "support_modules", dict)
        monkeypatch.setenv(library.CONTAINERS_ENVIRONMENT, "1")
        self.build = library.LeanBuild(cast(LeanContainerRunner, self), folder)

    tool_id = "tool-lean"

    def lean_flags(self) -> tuple[str, ...]:
        return ()

    def execute(self, argv: Sequence[str], **_: object) -> LeanCommandOutcome:
        assert not is_free(library.LOCK)
        self.now += self.takes
        self.started += 1
        return LeanCommandOutcome(True, self.status, 0, "", "", None, "no such image")

    def run(self, takes: float) -> None:
        self.takes = takes
        self.build.run(["true"])


def test_commands_of_one_turn_wait_for_it_once(host: Host, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    turns = Turns(tmp_path / "build", monkeypatch)
    with turns.build.one_turn():
        assert is_free(host.first), "Nothing is held before the first command."
        turns.run(20)
        other = host.holder()
        assert soon(lambda: host.waiting() == 1)
        turns.run(library.TURN_SECONDS - library.COMMAND_SECONDS - 20)
        turns.run(library.COMMAND_SECONDS)
        assert not other.held.is_set() and turns.now == library.TURN_SECONDS

    assert other.holds() and turns.started == 3


def test_a_turn_ends_before_a_command_that_could_run_past_its_time(
        host: Host, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    turns = Turns(tmp_path / "build", monkeypatch)
    with turns.build.one_turn():
        turns.run(library.TURN_SECONDS - library.COMMAND_SECONDS + 1)
        other = host.holder()
        assert soon(lambda: host.waiting() == 1)
        other.stop.set()
        turns.run(library.COMMAND_SECONDS)
        assert other.held.is_set(), "The one that waited had its turn first."
        turns.run(library.COMMAND_SECONDS)
        assert turns.started == 3 and not is_free(host.first)
    assert is_free(host.first)


def test_a_failed_command_ends_the_turn(host: Host, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    turns = Turns(tmp_path / "build", monkeypatch)
    turns.build.add({"Model.F": "def f := 1\n"})
    with pytest.raises(library.LeanBuildError, match="no module compiled"), turns.build.one_turn():
        turns.build.compile(["Model.F"])
    assert is_free(host.first)
    turns.status = "image_unavailable"
    with pytest.raises(library.LeanBuildError, match="no such image"), turns.build.one_turn():
        turns.run(1)
    assert is_free(host.first)
    turns.status = "succeeded"

    turns.run(library.TURN_SECONDS)
    assert is_free(host.first), "Without a shared turn, each command has its own."
