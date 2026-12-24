"""How a native case that goes wrong is reported, whichever way its process was started.

A case normally runs in a process made without the handlers that `fork` calls. If the target has threads,
it is made with them. Both files below have the same functions, and the second also keeps a thread running,
so each result of the second is what the first must report too. This does not wait for Lean.
"""

from __future__ import annotations

import random
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from appsec_review.container_runtime.catalog import load_catalog
from appsec_review.container_runtime.executor import ContainerExecutor
from appsec_review.lean.compare.inputs import Buffer, Case
from appsec_review.lean.compare.judge import Run, report_location
from appsec_review.lean.compare.run import Comparer, Comparison
from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.extract.capture import CompileUnit, capture
from appsec_review.lean.extract.library import LeanBuild, Library
from appsec_review.lean.extract.translate import Project
from appsec_review.lean.runner import LeanContainerRunner

ROOT = Path(__file__).resolve().parents[3]
ALONE, THREADED = "alone.cpp", "threaded.cpp"
#: The harness build leaves out the constructors of the target, except those with a priority below 100, which the
#: sanitizers use. A library that starts a thread would do it as early.
SOURCE = """#include <climits>
#include <cstdlib>
#include <fcntl.h>
#include <pthread.h>
#include <unistd.h>
#ifdef THREAD
static void *wait(void *) { for (;;) pause(); }
#endif
__attribute__((constructor(50))) static void start() {
  pthread_atfork(nullptr, nullptr, [] {
    int file = open("handled", O_WRONLY | O_CREAT | O_APPEND, 0644);
    write(file, ".", 1);
    close(file);
  });
#ifdef THREAD
  pthread_t thread;
  pthread_create(&thread, nullptr, wait, nullptr);
#endif
}
extern "C" {
int load(const int *p) { return *p; }
void store(int *p, int x) {
  *p = x;
}
int freed(int *p) {
  free(p);
  return *p;
}
int choose(const int *p) {
  if (*p) return 1;
  return 2;
}
int more(int x) { return x + 1; }
int crash(int x) {
  if (x == 1) __builtin_trap();
  return x;
}
int deep(int x) {
  volatile int kept[256];
  kept[x & 255] = x;
  return deep(x + 1) + kept[x & 127];
}
int spin(int x) {
  volatile int go = x;
  while (go) {}
  return x;
}
int *keep() { return new int(7); }
}
"""
FOUR = Buffer("malloc", 16, [7, 0, 0, 0])
HALF = Buffer("malloc", 16, [7, 0])
#: Its line in the file of cases takes more memory than a sanitizer build may allocate at once.
LARGE = Buffer("malloc", 16, [9, 0, 0, 0, *random.Random(1).randbytes(600_000)])
UNSET = Buffer("malloc", 16, [None] * 4)
#: By name: the function, its case, and what the report of the address build must have in it, or that of the
#: memory build if only that one finds something.
WRONG: dict[str, tuple[str, Case, str]] = {
    "reads past the end": ("load", Case([HALF], [("p", 0, 0)]), "heap-buffer-overflow"),
    "writes past the end": ("store", Case([HALF], [("p", 0, 0), ("i", 1, 0)]), "heap-buffer-overflow"),
    "reads a freed block": ("freed", Case([FOUR], [("p", 0, 0)]), "heap-use-after-free"),
    "reads through null": ("load", Case([], [("n", 0, 0)]), "null pointer"),
    "overflows": ("more", Case([], [("i", 2**31 - 1, 0)]), "signed integer overflow"),
    "stops at a trap": ("crash", Case([], [("i", 1, 0)]), ""),
    "runs out of stack": ("deep", Case([], [("i", 1, 0)]), "stack-overflow"),
}
RIGHT: dict[str, tuple[str, Case, int]] = {
    "reads a large block": ("load", Case([LARGE], [("p", 0, 0)]), 9),
    "reads": ("load", Case([FOUR], [("p", 0, 0)]), 7),
    "does not stop": ("crash", Case([], [("i", 2, 0)]), 2),
    "ends": ("spin", Case([], [("i", 0, 0)]), 0),
}
OTHER: dict[str, tuple[str, Case]] = {
    "chooses by an unset value": ("choose", Case([UNSET], [("p", 0, 0)])),
    "never ends": ("spin", Case([], [("i", 1, 0)])),
    "keeps a block": ("keep", Case()),
}
CASES = {name: row[:2] for name, row in {**WRONG, **RIGHT, **OTHER}.items()}


@pytest.fixture(scope="module")
def work(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("processes")


@pytest.fixture(scope="module")
def runs(work: Path) -> dict[str, dict[str, Run]]:
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not on this machine")
    for image in (LEAN_IMAGE_TAG_DEFAULT, "appsec-review/tool-native-cpp"):
        if not subprocess.run([docker, "image", "ls", "-q", image], capture_output=True, check=False).stdout:
            pytest.skip(f"the image {image} is not on this machine")
    if not (ROOT / "deploy/dagster/host-pins.toml").is_file():
        pytest.skip("this checkout has no deploy/dagster/host-pins.toml, which pins the images")
    source = work / "target"
    source.mkdir()
    (source / ALONE).write_text(SOURCE)
    (source / THREADED).write_text(f'#define THREAD\n#include "{ALONE}"\n')
    executor = ContainerExecutor(load_catalog(ROOT), work)
    units = [CompileUnit(unit, str(source), ("clang-18", "-c", str(source / unit))) for unit in (ALONE, THREADED)]
    captured = capture(executor, source, units, work / "ir")
    found = {}
    for unit in (ALONE, THREADED):
        project = Project()
        project.add_unit(unit, captured.units[unit].text())
        build = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=work), work / "lean")
        comparer = Comparer(Library(project), captured, executor, build, work / unit)
        plans, lines = [], []
        for n, (function, case) in enumerate(CASES.values()):
            plan = comparer.plan((unit, function), 1, 1, 1)
            assert not isinstance(plan, Comparison), plan.reason
            plans.append(plan)
            lines.append(case.line(f"{n}.0", n))
        comparer.work.mkdir(parents=True)
        answers, _ = comparer.native(unit, plans, comparer.work, lines, signs=True)
        assert comparer.notes == []
        found[unit] = {name: answers[f"{n}.0"] for n, name in enumerate(CASES)}
    return found


def kind(run: Run | None) -> object:
    """Where the stack ends is chosen for each process, so which line of a function meets the end is not fixed."""
    assert run is not None
    return run.status, run.report["tool"], "stack-overflow" in run.report["message"], [f[0] for f in run.report["frames"][-3:]]


def said(run: Run | None) -> object:
    """All that is recorded about a run, without addresses and process numbers, which differ between any two."""
    assert run is not None
    report = {key: re.sub(r"0x[0-9a-f]+|==\d+==|\bT\d+\b", "?", str(value)) for key, value in run.report.items() if key != "state"}
    return run.status, run.values, run.regions, run.left, report, report_location(run.report, frozenset())


def test_only_a_target_with_threads_is_forked_with_the_handlers(work: Path, runs: dict[str, dict[str, Run]]) -> None:
    assert set(runs) == {ALONE, THREADED} and not (work / ALONE / "handled").exists()
    assert len((work / THREADED / "handled").read_text()) == 2 * len(CASES), "one for each case of both native builds"


@pytest.mark.parametrize("name", CASES)
def test_a_case_ends_the_same_way_with_and_without_the_handlers(runs: dict[str, dict[str, Run]], name: str) -> None:
    alone, threaded = runs[ALONE][name], runs[THREADED][name]
    same = kind if name == "runs out of stack" else said
    assert same(alone) == same(threaded)
    assert same(alone.memory) == same(threaded.memory)


@pytest.mark.parametrize("name", WRONG)
def test_an_error_is_reported_with_its_kind_and_line(runs: dict[str, dict[str, Run]], name: str) -> None:
    function, _, kind = WRONG[name]
    run = runs[ALONE][name]
    assert run.status == "report" and kind in str(run.report)
    place = report_location(run.report, frozenset())
    assert place is not None and place[0].endswith(ALONE)
    first = next(n for n, line in enumerate(SOURCE.splitlines(), 1) if f"{function}(" in line)
    assert first <= place[1] <= first + 3


@pytest.mark.parametrize("name", RIGHT)
def test_a_case_after_a_failed_one_still_has_its_result(runs: dict[str, dict[str, Run]], name: str) -> None:
    run = runs[ALONE][name]
    assert (run.status, run.values) == ("ok", [("i", RIGHT[name][2])])
    assert run.memory and run.memory.status == "ok"


def test_a_use_of_an_unset_value_is_reported_with_its_line(runs: dict[str, dict[str, Run]]) -> None:
    run = runs[ALONE]["chooses by an unset value"].memory
    assert run and run.report["tool"] == "memory"
    line = 1 + SOURCE.splitlines().index("  if (*p) return 1;")
    place = report_location(run.report, frozenset())
    assert place is not None and (Path(place[0]).name, place[1]) == (ALONE, line)


def test_a_case_that_never_ends_is_stopped(runs: dict[str, dict[str, Run]]) -> None:
    run = runs[ALONE]["never ends"]
    assert run.status == "report" and run.report["code"] in (1000 + 24, 1000 + 14)


def test_a_block_that_is_never_released_is_seen(runs: dict[str, dict[str, Run]]) -> None:
    run = runs[ALONE]["keeps a block"]
    assert run.left is not None and [size for size, _ in run.left] == [4]
