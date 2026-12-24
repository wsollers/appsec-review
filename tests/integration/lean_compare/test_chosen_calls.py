"""Functions that call code which no test may run, compared with answers that the model chose.

The native builds do what an answer says instead of calling the function, so nothing here opens a file or
starts a program.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest

from appsec_review.container_runtime.catalog import load_catalog
from appsec_review.container_runtime.executor import ContainerExecutor
from appsec_review.lean.compare import run
from appsec_review.lean.compare.answers import ENDS, KEPT, Answer, At, Int, New, Null, Write, words
from appsec_review.lean.compare.controls import CONTROLS, printer_for
from appsec_review.lean.compare.inputs import Buffer, Case
from appsec_review.lean.compare.judge import Run
from appsec_review.lean.compare.run import Comparer, Comparison
from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.determination.outside import Outside, Signature
from appsec_review.lean.extract.capture import CompileUnit, capture
from appsec_review.lean.extract.library import LeanBuild, Library
from appsec_review.lean.extract.translate import Project
from appsec_review.lean.runner import LeanContainerRunner

ROOT = Path(__file__).resolve().parents[3]
UNIT = "a.cpp"
SOURCE = """#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <unistd.h>
extern "C" {
// Stands for a function of the target that must not run here.
int pay(int cents) {
  if (system("pay") == 7) abort();
  return cents > 0 ? 0 : -1;
}

int use_system(const char *p) {
  int status = system(p);
  return status == -1 ? -1 : status == 0 ? 1 : 2;
}
int use_read(const char *path) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -errno;
  char text[6];
  long n = read(fd, text, sizeof text);
  close(fd);
  return n > 0 ? text[n - 1] : 0;
}
int use_unread(int fd) {
  char text[6];
  long n = read(fd, text, sizeof text);
  return n < 0 ? 0 : text[2];
}
int use_fcntl(int fd) {
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags == -1) return -1;
  return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}
long use_file(const char *path, char *to) {
  FILE *f = fopen(path, "r");
  if (!f) return -1;
  size_t n = fread(to, 1, 3, f);
  fclose(f);
  return long(n);
}
FILE *use_open(const char *path) { return fopen(path, "r"); }
int use_pay(short cents, int *paid) {
  *paid = cents;
  int got = pay(cents);
  if (got == 0) *paid = 0;
  return got;
}
int use_remove(const char *p) { return remove(p); }
void note(int v) {
  if (system("note") == v) abort();
}
int use_late(int x) {
  int v;
  if (x >= 3) note(x);
  return v > 0 ? 1 : 2;
}
}
"""
NAMES = ("use_system", "use_read", "use_unread", "use_fcntl", "use_file", "use_open", "use_pay")
#: The types of the calls. What they may do is in the description of the C library.
CALLED = {
    "system": "i32 (ptr)",
    "open": "i32 (ptr, i32)",
    "read": "i64 (i32, ptr, i64)",
    "close": "i32 (i32)",
    "fcntl": "i32 (i32, i32, i32)",
    "fopen": "ptr (ptr, ptr)",
    "fread": "i64 (ptr, i64, i64, ptr)",
    "fclose": "i32 (ptr)",
    "__errno_location": "ptr ()",
}


def descriptions() -> list[Outside]:
    library = json.loads((ROOT / "data/lean/libraries/glibc-2.39.json").read_text())
    texts = {row["symbol"]: entry["lean_expr"] for entry in library["functions"] for row in entry["symbols"]}
    rows = [Outside.read(name, Signature.of(name, kind), (), texts[name]) for name, kind in CALLED.items()]
    pay = "returns or ends; ensures result.toInt = 0 \u2228 result.toInt = -1"
    rows.append(Outside.read("pay", Signature.of("pay", "i32 (i32)"), (), pay))
    rows.append(Outside.read("note", Signature.of("note", "void (i32)"), (), "returns"))
    return [row.with_errno() for row in rows]


@pytest.fixture(scope="module")
def comparer(tmp_path_factory: pytest.TempPathFactory) -> Comparer:
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not on this machine")
    for image in (LEAN_IMAGE_TAG_DEFAULT, "appsec-review/tool-native-cpp"):
        if not subprocess.run([docker, "image", "ls", "-q", image], capture_output=True, check=False).stdout:
            pytest.skip(f"the image {image} is not on this machine")
    if not (ROOT / "deploy/dagster/host-pins.toml").is_file():
        pytest.skip("this checkout has no deploy/dagster/host-pins.toml, which pins the images")
    folder = tmp_path_factory.mktemp("chosen")
    source = folder / "target"
    source.mkdir()
    (source / UNIT).write_text(SOURCE)
    executor = ContainerExecutor(load_catalog(ROOT), folder)
    captured = capture(
        executor,
        source,
        [CompileUnit(UNIT, str(source), ("clang-18", "-c", str(source / UNIT)))],
        folder / "ir",
    )
    project = Project(("pay", "note"))
    project.add_unit(UNIT, captured.units[UNIT].text())
    build = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=folder), folder / "lean")
    return Comparer(Library(project), captured, executor, build, folder / "work", descriptions())


PATH = Buffer("malloc", 16, [*b"name", 0])
ERRNO = Buffer("g:(errno)", 4, [7, 0, 0, 0])


def failed(buffer: int, code: int) -> Write:
    return Write(At("p", buffer), (code, 0, 0, 0))


OPENED = Answer("open", "pi", "i", values=(Int(3),))
CLOSED = Answer("close", "i", "i", values=(Int(0),))
STREAM = New("m", (0, 0, 0xAD, 0xFB, *[None] * 212))
#: By name: the function, the case without its answers, and the answers.
BY_HAND: dict[str, tuple[str, Case, tuple[Answer, ...]]] = {
    "returns": ("use_system", Case([PATH, ERRNO], [("p", 0, 0)]), (Answer("system", "p", "i", values=(Int(256),)),)),
    "sets errno": (
        "use_read",
        Case([PATH, ERRNO], [("p", 0, 0)]),
        (
            Answer("open", "pi", "i", values=(Int(2**32 - 1),), writes=(failed(1, 2),)),
            Answer("__errno_location", "", "p", values=(At("p", 1),)),
        ),
    ),
    "fills a local variable": (
        "use_read",
        Case([PATH, ERRNO], [("p", 0, 0)]),
        (OPENED, Answer("read", "ipl", "l", values=(Int(2),), writes=(Write(At("a", 1), (65, 66, *[KEPT] * 4)),)), CLOSED),
    ),
    "fills too little": (
        "use_unread",
        Case([ERRNO], [("i", 3, 0)]),
        (Answer("read", "ipl", "l", values=(Int(2),), writes=(Write(At("a", 1), (65, 66, *[KEPT] * 4)),)),),
    ),
    "creates and releases": (
        "use_file",
        Case([PATH, Buffer("malloc", 16, [None] * 4), ERRNO], [("p", 0, 0), ("p", 1, 0)]),
        (
            Answer("fopen", "pp", "p", values=(At("o", 0),), new=(STREAM,)),
            Answer("fread", "pllp", "l", values=(Int(1),),
                   writes=(Write(At("a", 0), (9, None, None)), Write(At("a", 3, 4), (5,)))),
            Answer("fclose", "p", "i", values=(Int(0),), released=(At("a", 0),)),
        ),
    ),
    "creates": (
        "use_open", Case([PATH, ERRNO], [("p", 0, 0)]), (Answer("fopen", "pp", "p", values=(At("o", 0),), new=(STREAM,)),)
    ),
    "fails": (
        "use_open", Case([PATH, ERRNO], [("p", 0, 0)]), (Answer("fopen", "pp", "p", values=(Null(),), writes=(failed(1, 13),)),)
    ),
    "ends": (
        "use_pay", Case([Buffer("malloc", 16, [None] * 4), ERRNO], [("i", 5, 0), ("p", 0, 0)]), (Answer("pay", "i", "i", ENDS),)
    ),
    "has too few": ("use_fcntl", Case([ERRNO], [("i", 3, 0)]), (Answer("fcntl", "iii", "i", values=(Int(2),)),)),
}


@pytest.fixture(scope="module")
def by_hand(comparer: Comparer) -> dict[str, Run]:
    """What the native builds do with answers that were written here. It does not wait for Lean."""
    plans, lines = [], []
    for n, (function, case, answers) in enumerate(BY_HAND.values()):
        plan = comparer.plan((UNIT, function), 1, 1, 1, answers=True)
        assert not isinstance(plan, Comparison), plan.reason
        assert plan.chosen
        plans.append(plan)
        lines.append(replace(case, answers=" ".join(words(answers))).line(f"{n}.0", n))
    folder = comparer.work / "alone"
    folder.mkdir(parents=True)
    runs, _ = comparer.native(UNIT, plans, folder, lines, signs=True)
    assert comparer.notes == []
    return {name: runs[f"{n}.0"] for n, name in enumerate(BY_HAND)}


@pytest.mark.parametrize("name", [n for n in BY_HAND if n not in ("fills too little", "ends", "has too few")])
def test_native_goes_on_with_the_answers_of_the_case(by_hand: dict[str, Run], name: str) -> None:
    run = by_hand[name]
    assert (run.status, run.memory and run.memory.status) == ("ok", "ok")
    assert [c.detail.split()[0] for c in run.calls] == [a.symbol for a in BY_HAND[name][2]]
    assert all(c.answer for c in run.calls)


def result(run: Run) -> object:
    return run.values[0][1]


def test_native_returns_what_the_answers_lead_to(by_hand: dict[str, Run]) -> None:
    assert result(by_hand["returns"]) == 2
    assert result(by_hand["sets errno"]) == 2**32 - 2
    assert result(by_hand["fills a local variable"]) == 66
    assert result(by_hand["creates and releases"]) == 1


def test_native_finds_a_use_of_what_a_call_left_unset(by_hand: dict[str, Run]) -> None:
    run = by_hand["fills too little"]
    assert run.memory and run.memory.report["tool"] == "memory"


def test_native_ends_where_an_answer_says_so(by_hand: dict[str, Run]) -> None:
    run = by_hand["ends"]
    assert run.status == "report" and run.report["state"]


def test_native_stops_at_a_call_without_an_answer(by_hand: dict[str, Run]) -> None:
    run = by_hand["has too few"]
    assert (run.status, run.detail) == ("unanswered", "fcntl")
    assert [bool(c.answer) for c in run.calls] == [True, False]


@pytest.fixture(scope="module")
def results(comparer: Comparer) -> dict[str, Comparison]:
    found = comparer.compare(UNIT, [*NAMES, "use_remove"], count=60, seed=1, controls=12)
    return {r.key[1]: r for r in found}


@pytest.mark.parametrize("name", NAMES)
def test_both_sides_agree(results: dict[str, Comparison], name: str) -> None:
    r = results[name]
    assert (r.reason, r.mismatches, dict(r.failed)) == ("", [], {})
    assert r.agreed > sum(r.inconclusive.values())
    assert sum(r.chosen.values()) > 0 and not r.recorded


def test_the_answers_lead_to_both_success_and_failure(results: dict[str, Comparison]) -> None:
    for name in ("use_read", "use_file", "use_system"):
        assert results[name].covered == results[name].regions, name


def test_an_unset_byte_that_a_description_leaves_is_reported(results: dict[str, Comparison]) -> None:
    assert results["use_unread"].errors["uninitRead"] > 0


def test_a_call_can_end_the_program(results: dict[str, Comparison]) -> None:
    assert results["use_pay"].errors[""] > 0


def test_wrong_models_are_noticed(results: dict[str, Comparison]) -> None:
    ways = [c for r in results.values() for c in r.wrong_models if "outside code" in c.name]
    assert [c.name for c in ways if not c.detected] == []
    assert len({c.name for c in ways}) == 3


def test_a_missing_call_before_an_unset_read_is_a_difference(comparer: Comparer) -> None:
    """The model has ``x > 3``. The memory build stops at the call, for which the model has no answer."""
    named = {c.name: c for c in CONTROLS}
    wrong = "a signed comparison excludes equality"
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(run, "choose", lambda *_: [(wrong, printer_for(named[wrong], 0))])
        (r,) = comparer.compare(UNIT, ["use_late"], count=120, seed=1)
    assert (r.reason, r.mismatches, dict(r.failed)) == ("", [], {})
    assert r.errors["uninitRead"] > 40 and r.agreed > sum(r.inconclusive.values())
    assert [(c.name, c.detected) for c in r.wrong_models] == [(wrong, True)]


def test_chosen_answers_say_nothing_about_the_description(results: dict[str, Comparison]) -> None:
    checks = results["use_system"].described["system"]
    assert (checks.checked, checks.contradictions) == (0, [])
    assert checks.not_run == "calls system, which no run may call with made-up arguments"


def test_a_call_without_a_description_is_not_compared(results: dict[str, Comparison]) -> None:
    assert results["use_remove"].reason == (
        "calls remove, which no run may call with made-up arguments, and no assumption says in Lean what it may answer"
    )
