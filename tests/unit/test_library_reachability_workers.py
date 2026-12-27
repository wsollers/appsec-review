"""A stopped library analysis leaves no worker behind."""

from pathlib import Path
import subprocess
import sys
import time

_PARENT = """
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import sys, time

from appsec_review.library_reachability.workers import start

def beat(path):
    for number in range(600):
        Path(path).write_text(str(number))
        time.sleep(0.05)

if __name__ == "__main__":
    with ProcessPoolExecutor(2, initializer=start) as pool:
        list(pool.map(beat, sys.argv[1:]))
"""


def _until(condition, seconds: float) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(0.05)
    return False


def test_workers_end_when_their_parent_is_killed(tmp_path: Path) -> None:
    script = tmp_path / "parent.py"
    script.write_text(_PARENT)
    beats = [tmp_path / "one", tmp_path / "two"]
    parent = subprocess.Popen([sys.executable, str(script), *map(str, beats)])
    try:
        assert _until(lambda: all(item.exists() for item in beats), 6), "the workers never started"
    finally:
        parent.kill()
        parent.wait()

    def quiet() -> bool:
        before = [item.read_text() for item in beats]
        time.sleep(0.4)
        return before == [item.read_text() for item in beats]

    assert _until(quiet, 5), "a worker went on after its parent was killed"
