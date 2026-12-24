"""A Lean command that runs out of time: the next one goes on with the cases that are left."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest
from appsec_review.lean.compare.run import Comparer, read_runs


class SlowBuild:
    """Answers at most ``speed`` cases of each file before the time is over."""

    def __init__(self, folder: Path, speed: int, ends: Callable[[str], str]) -> None:
        self.folder, self.speed, self.ends = folder, speed, ends
        self.asked: list[int] = []

    def run(self, command: list[str]) -> SimpleNamespace:
        late, asked = False, 0
        for k in (0, 1):
            names = [r.split(" ", 1)[0] for r in (self.folder / f"cases{k}.txt").read_text().splitlines()]
            asked += len(names)
            late |= len(names) > self.speed
            (self.folder / f"model{k}.txt").write_text("".join(self.ends(n) for n in names[: self.speed]))
        self.asked.append(asked)
        return SimpleNamespace(status="timeout" if late else "succeeded", stdout="", stderr="")


def driven(tmp_path: Path, build: SlowBuild, count: int) -> dict:
    comparer = Comparer(None, None, None, build, tmp_path)  # type: ignore[arg-type]
    return comparer.driven([f"0.{i}.0 0 0 0" for i in range(count)], read_runs)


def test_the_cases_that_are_left_get_a_command_of_their_own(tmp_path: Path) -> None:
    build = SlowBuild(tmp_path, 4, lambda name: f"{name} ok u\n")
    assert sorted(driven(tmp_path, build, 20)) == sorted(f"0.{i}.0" for i in range(20))
    assert build.asked[0] == 20 and build.asked == sorted(build.asked, reverse=True) and len(build.asked) > 2


def test_the_last_case_before_the_time_was_over_is_run_again(tmp_path: Path) -> None:
    # The run without some checks follows in a line of its own, which can be missing.
    first = True

    def ends(name: str) -> str:
        nonlocal first
        cut, first = first and name == "0.3.0", first and name != "0.3.0"
        return f"{name} ub signedOverflow f 3\n" + ("" if cut else f"{name}~ ok u\n")

    found = driven(tmp_path, SlowBuild(tmp_path, 4, ends), 20)
    assert len(found) == 40 and "0.3.0~" in found


def test_a_command_that_answers_next_to_nothing_is_an_error(tmp_path: Path) -> None:
    build = SlowBuild(tmp_path, 2, lambda name: f"{name} ok u\n")
    with pytest.raises(RuntimeError, match="answered 2 of 40 cases. timeout"):
        driven(tmp_path, build, 40)
    assert build.asked == [40]
