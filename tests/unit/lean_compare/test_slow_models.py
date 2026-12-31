"""A Lean command that runs out of time: the next one goes on with the cases that are left."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.lean.compare.judge import Run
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
    return comparer.driven([f"0.{i}.0 0 0 0" for i in range(count)], read_runs, (Run("fuel"), Run("harness")))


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


class FullBuild:
    """Like ``Driver.lean``, but its process ends where ``deep`` says that a model needs too much stack."""

    def __init__(self, folder: Path, deep: Callable[[str], bool], line: str = "ok u") -> None:
        self.folder, self.deep, self.line = folder, deep, line
        self.asked: list[list[str]] = []

    def run(self, command: list[str]) -> SimpleNamespace:
        self.asked.append([])
        for k in (0, 1):
            out, said = "", ""
            for row in (self.folder / f"cases{k}.txt").read_text().splitlines():
                name = row.split(" ", 1)[0]
                self.asked[-1].append(name)
                if self.deep(name):
                    said = "uncaught exception: deep recursion was detected at 'interpreter' (potential solution: ...)\n"
                    out += self.before(name)
                    break
                out += f"{name} {self.line}\n"
            (self.folder / f"model{k}.txt").write_text(out)
            (self.folder / f"said{k}.txt").write_text(said)
        return SimpleNamespace(status="succeeded", stdout="", stderr="")

    def before(self, name: str) -> str:
        return ""


def test_only_the_case_that_filled_the_stack_loses_its_result(tmp_path: Path) -> None:
    found = driven(tmp_path, FullBuild(tmp_path, lambda name: name in ("0.3.0", "0.15.0")), 20)
    assert len(found) == 20
    assert {name for name, run in found.items() if run.status != "ok"} == {"0.3.0", "0.15.0"}
    assert {found["0.3.0"].status, found["0.15.0"].status} == {"fuel"}


def test_a_case_whose_second_run_filled_the_stack_has_no_result(tmp_path: Path) -> None:
    class Second(FullBuild):
        def before(self, name: str) -> str:
            return f"{name} ub signedOverflow f 3\n"

    found = driven(tmp_path, Second(tmp_path, lambda name: name == "0.3.0"), 20)
    assert found["0.3.0"].status == "fuel" and "0.3.0~" not in found


def test_a_model_that_keeps_filling_the_stack_is_not_run_again_and_the_others_are(tmp_path: Path) -> None:
    build = FullBuild(tmp_path, lambda name: name.endswith(".1"))
    comparer = Comparer(None, None, None, build, tmp_path)  # type: ignore[arg-type]
    rows = [f"0.{i}.{k} {k} 0 0" for k in (0, 1, 2) for i in range(30)]
    found = comparer.driven(rows, read_runs, (Run("fuel"), Run("harness", "too often")))
    assert len(found) == 90 and len(build.asked) < 6
    assert {found[f"0.{i}.{k}"].status for i in range(30) for k in (0, 2)} == {"ok"}
    assert Counter(found[f"0.{i}.1"].status for i in range(30))["fuel"] in (3, 4)
    assert {found[f"0.{i}.1"].status for i in range(30)} == {"fuel", "harness"}


def test_a_process_that_ends_without_a_known_reason_is_an_error(tmp_path: Path) -> None:
    class Silent(FullBuild):
        def run(self, command: list[str]) -> SimpleNamespace:
            done = super().run(command)
            (self.folder / "said0.txt").write_text("Killed\n")
            return done

    with pytest.raises(RuntimeError, match="answered 13 of 20 cases. succeeded: Killed"):
        driven(tmp_path, Silent(tmp_path, lambda name: name == "0.3.0"), 20)
